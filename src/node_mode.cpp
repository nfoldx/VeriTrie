#include <veritrie/node_mode.hpp>
#include <veritrie/store.hpp>

#include <array>
#include <cstring>
#include <stdexcept>
#include <string_view>

namespace veritrie
{
   std::optional<NodeExecutionMode> parse_node_mode(std::string_view mode_str) noexcept
   {
      if (mode_str == "dev")
         return NodeExecutionMode::Dev;
      if (mode_str == "anchored")
         return NodeExecutionMode::Anchored;
      if (mode_str == "witnessed")
         return NodeExecutionMode::Witnessed;
      if (mode_str == "federated")
         return NodeExecutionMode::Federated;
      return std::nullopt;
   }

   std::string_view node_mode_to_string(NodeExecutionMode mode) noexcept
   {
      switch (mode)
      {
         case NodeExecutionMode::Dev:
            return "dev";
         case NodeExecutionMode::Anchored:
            return "anchored";
         case NodeExecutionMode::Witnessed:
            return "witnessed";
         case NodeExecutionMode::Federated:
            return "federated";
      }
      return "dev";
   }

   void validate_node_mode_config(const NodeModeConfig& cfg)
   {
      if (cfg.producer_name.empty())
         throw std::invalid_argument("producer_name must be non-empty");

      switch (cfg.mode)
      {
         case NodeExecutionMode::Dev:
            if (cfg.validator_count == 0)
               throw std::invalid_argument("dev mode requires validator_count >= 1");
            break;
         case NodeExecutionMode::Anchored:
            if (cfg.anchor_interval_commits == 0)
               throw std::invalid_argument("anchored mode requires anchor_interval_commits >= 1");
            if (cfg.validator_count == 0)
               throw std::invalid_argument("anchored mode requires validator_count >= 1");
            break;
         case NodeExecutionMode::Witnessed:
            if (cfg.anchor_interval_commits == 0)
               throw std::invalid_argument("witnessed mode requires anchor_interval_commits >= 1");
            if (cfg.validator_count == 0)
               throw std::invalid_argument("witnessed mode requires validator_count >= 1");
            if (cfg.witness_count == 0)
               throw std::invalid_argument("witnessed mode requires witness_count >= 1");
            break;
         case NodeExecutionMode::Federated:
            if (cfg.validator_count < 4)
               throw std::invalid_argument(
                   "federated mode requires validator_count >= 4 (3f + 1 Byzantine quorum invariant)");
            break;
      }
   }

   struct ModeRuntime::Impl
   {
      static constexpr std::uint16_t kDefaultRootId = 0;

      static std::filesystem::path make_store_dir(const std::filesystem::path& data_dir,
                                                  const NodeModeConfig&        cfg)
      {
         validate_node_mode_config(cfg);
         std::filesystem::create_directories(data_dir);
         return data_dir / "store";
      }

      static constexpr std::string_view kCommitsKey = "veritrie.mode.commits";

      static SyncPolicy resolve_sync_policy(const NodeModeConfig& cfg) noexcept
      {
         if (cfg.mode == NodeExecutionMode::Federated || cfg.sync_wal_on_commit)
            return SyncPolicy::Full;
         if (cfg.mode == NodeExecutionMode::Anchored || cfg.mode == NodeExecutionMode::Witnessed)
            return SyncPolicy::Flush;
         return SyncPolicy::None;
      }

      Impl(const std::filesystem::path& data_dir, NodeModeConfig config)
          : cfg(std::move(config)),
            store(make_store_dir(data_dir, cfg),
                  StoreConfig{
                      .segment_bytes = cfg.segment_bytes,
                      .sync          = resolve_sync_policy(cfg),
                  },
                  OpenMode::Create),
            dwal(data_dir / "wal",
                 store.art(),
                 DwalConfig{
                     .swap_threshold_ops = 100'000,
                     .sync_wal_on_write  = (cfg.mode == NodeExecutionMode::Federated) || cfg.sync_wal_on_commit,
                 }),
            merkleizer(store.art())
      {
         auto ws      = store.start_write_session();
         current_root = ws->get_top_root();
         if (current_root)
            dwal.set_base_root(kDefaultRootId, current_root);
         auto              local = ws->get_local_root();
         std::vector<char> raw_commits;
         if (local && ws->get(local, kCommitsKey, &raw_commits) &&
             raw_commits.size() == sizeof(commits))
         {
            std::memcpy(&commits, raw_commits.data(), sizeof(commits));
         }
         commits += dwal.root_stats(kDefaultRootId).wal_replayed;
      }

      void persist_snapshot(bool must_sync)
      {
         auto ws    = store.start_write_session();
         auto local = ws->get_local_root();
         std::array<char, sizeof(commits)> buf{};
         std::memcpy(buf.data(), &commits, sizeof(commits));
         ws->upsert(local, kCommitsKey, buf);
         ws->set_local_root(local);
         ws->set_top_root(current_root, must_sync);
      }

      CheckpointRecord emit_checkpoint()
      {
         current_root         = dwal.flush(kDefaultRootId, true);
         const bool must_sync = (cfg.mode != NodeExecutionMode::Dev) || cfg.sync_wal_on_commit;
         persist_snapshot(must_sync);
         auto             root = merkleizer.compute_root(current_root);
         CheckpointRecord rec{
             .commit_seq     = commits,
             .state_root     = root,
             .state_root_hex = bytes_to_hex(
                 {reinterpret_cast<const std::byte*>(root.data()), root.size()}),
         };
         checkpoints.push_back(rec);
         return rec;
      }

      NodeModeConfig                cfg;
      Store                         store;
      DwalEngine                    dwal;
      Merkleizer                    merkleizer;
      ArtRoot                       current_root{};
      std::uint64_t                 commits = 0;
      std::vector<CheckpointRecord> checkpoints;
   };

   ModeRuntime::ModeRuntime(const std::filesystem::path& data_dir, NodeModeConfig cfg)
       : _impl(std::make_unique<Impl>(data_dir, std::move(cfg)))
   {
   }

   ModeRuntime::~ModeRuntime() = default;

   std::optional<CheckpointRecord> ModeRuntime::commit_kv(std::span<const std::byte> key,
                                                          std::span<const std::byte> value)
   {
      const bool must_sync =
          (_impl->cfg.mode == NodeExecutionMode::Federated) || _impl->cfg.sync_wal_on_commit;

      DwalMutation mut{
          .is_remove = false,
          .tag       = ValueTag::Bytes,
          .key       = key,
          .value     = value,
      };
      _impl->dwal.apply_batch(Impl::kDefaultRootId, std::span<const DwalMutation>(&mut, 1),
                              must_sync);
      ++_impl->commits;

      if (_impl->cfg.mode == NodeExecutionMode::Federated)
      {
         return _impl->emit_checkpoint();
      }
      if ((_impl->cfg.mode == NodeExecutionMode::Anchored ||
           _impl->cfg.mode == NodeExecutionMode::Witnessed) &&
          _impl->cfg.anchor_interval_commits > 0 &&
          (_impl->commits % _impl->cfg.anchor_interval_commits) == 0)
      {
         return _impl->emit_checkpoint();
      }
      return std::nullopt;
   }

   std::optional<std::vector<std::byte>> ModeRuntime::get(std::span<const std::byte> key) const
   {
      return _impl->dwal.get(Impl::kDefaultRootId, key);
   }

   AnchoredMerkleProof ModeRuntime::prove_key(std::span<const std::byte> key)
   {
      _impl->current_root = _impl->dwal.flush(Impl::kDefaultRootId, true);
      auto     root       = _impl->merkleizer.compute_root(_impl->current_root);
      ValueTag tag        = ValueTag::Bytes;
      auto     val        = _impl->store.art().get(_impl->current_root, key, &tag);
      auto     proof      = val.has_value()
                                ? _impl->merkleizer.prove_inclusion(_impl->current_root, key)
                                : _impl->merkleizer.prove_non_inclusion(_impl->current_root, key);
      BlockHeaderAnchor anchor{
          .block_num  = static_cast<std::uint32_t>(_impl->commits),
          .block_id   = checksum_to_hex(root),
          .producer   = _impl->cfg.producer_name,
          .state_root = root,
      };
      return AnchoredMerkleProof{
          .version   = std::string(kAnchoredProofVersion),
          .anchor    = std::move(anchor),
          .value_tag = tag,
          .value     = val.value_or(std::vector<std::byte>{}),
          .proof     = std::move(proof),
      };
   }

   void ModeRuntime::flush_and_sync()
   {
      _impl->dwal.sync_wal();
      _impl->current_root = _impl->dwal.flush(Impl::kDefaultRootId, true);
      _impl->persist_snapshot(true);
   }

   NodeExecutionMode ModeRuntime::mode() const noexcept
   {
      return _impl->cfg.mode;
   }

   std::uint64_t ModeRuntime::commit_count() const noexcept
   {
      return _impl->commits;
   }

   const std::vector<CheckpointRecord>& ModeRuntime::checkpoints() const noexcept
   {
      return _impl->checkpoints;
   }

   DwalRootStats ModeRuntime::stats() const
   {
      return _impl->dwal.root_stats(Impl::kDefaultRootId);
   }

}  // namespace veritrie
