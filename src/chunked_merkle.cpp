#include <veritrie/chunked_merkle.hpp>

#include "detail/merkle_hash.hpp"

#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
#include <immintrin.h>
#define VERITRIE_HAS_X86_AVX2_TARGET 1
#elif (defined(__aarch64__) || defined(_M_ARM64)) && defined(__ARM_NEON)
#include <arm_neon.h>
#define VERITRIE_HAS_ARM64_NEON_TARGET 1
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

namespace veritrie
{
   namespace
   {
      constexpr std::uint8_t kSnapshotFlatTag  = 0x10;
      constexpr std::uint8_t kSnapshotChunkTag = 0x11;
      constexpr std::uint8_t kSnapshotNodeTag  = 0x12;
      constexpr std::uint8_t kSnapshotRootTag  = 0x13;

      void update_u64_le(detail::Sha256Hasher& h, std::uint64_t v)
      {
         const std::uint8_t le[8] = {
             static_cast<std::uint8_t>(v & 0xFFu),
             static_cast<std::uint8_t>((v >> 8) & 0xFFu),
             static_cast<std::uint8_t>((v >> 16) & 0xFFu),
             static_cast<std::uint8_t>((v >> 24) & 0xFFu),
             static_cast<std::uint8_t>((v >> 32) & 0xFFu),
             static_cast<std::uint8_t>((v >> 40) & 0xFFu),
             static_cast<std::uint8_t>((v >> 48) & 0xFFu),
             static_cast<std::uint8_t>((v >> 56) & 0xFFu),
         };
         h.update(le, sizeof(le));
      }

      Checksum256 hash_flat_snapshot(std::span<const std::byte> payload)
      {
         detail::Sha256Hasher h;
         h.update_u8(kSnapshotFlatTag);
         update_u64_le(h, static_cast<std::uint64_t>(payload.size()));
         if (!payload.empty())
            h.update(payload.data(), payload.size());
         return h.finalize();
      }

      Checksum256 hash_raw_sha256(std::span<const std::byte> bytes)
      {
         detail::Sha256Hasher h;
         if (!bytes.empty())
            h.update(bytes.data(), bytes.size());
         return h.finalize();
      }

      Checksum256 seal_chunk_leaf(std::size_t        chunk_idx,
                                  std::size_t        chunk_len,
                                  const Checksum256& raw_digest)
      {
         detail::Sha256Hasher h;
         h.update_u8(kSnapshotChunkTag);
         update_u64_le(h, static_cast<std::uint64_t>(chunk_idx));
         h.update_u32(static_cast<std::uint32_t>(chunk_len));
         h.update(raw_digest.data(), raw_digest.size());
         return h.finalize();
      }

      Checksum256 fold_chunk_tree(const std::vector<Checksum256>& leaves)
      {
         if (leaves.empty())
            return Checksum256{};
         std::vector<Checksum256> level = leaves;
         std::vector<Checksum256> next;
         while (level.size() > 1)
         {
            next.clear();
            next.reserve((level.size() + 1) / 2);
            for (std::size_t i = 0; i + 1 < level.size(); i += 2)
            {
               detail::Sha256Hasher h;
               h.update_u8(kSnapshotNodeTag);
               h.update(level[i].data(), level[i].size());
               h.update(level[i + 1].data(), level[i + 1].size());
               next.push_back(h.finalize());
            }
            if ((level.size() & 1u) != 0)
               next.push_back(level.back());
            level.swap(next);
         }
         return level.front();
      }

      Checksum256 seal_chunked_root(std::size_t        payload_bytes,
                                    std::size_t        chunk_bytes,
                                    const Checksum256& top_digest)
      {
         detail::Sha256Hasher h;
         h.update_u8(kSnapshotRootTag);
         update_u64_le(h, static_cast<std::uint64_t>(payload_bytes));
         h.update_u32(static_cast<std::uint32_t>(chunk_bytes));
         h.update(top_digest.data(), top_digest.size());
         return h.finalize();
      }

#ifdef VERITRIE_HAS_X86_AVX2_TARGET
      constexpr std::array<std::uint32_t, 64> kSha256K = {
          0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
          0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
          0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
          0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
          0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
          0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
          0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
          0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
          0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
          0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
          0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
      };

      constexpr std::array<std::uint32_t, 8> kSha256IV = {
          0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
          0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
      };

      [[gnu::target("avx2")]] inline __m256i rotr_avx2(__m256i x, int n) noexcept
      {
         return _mm256_or_si256(_mm256_srli_epi32(x, n), _mm256_slli_epi32(x, 32 - n));
      }

      [[gnu::target("avx2")]] void compress_block_avx2(__m256i                               state[8],
                                                       const std::array<const std::byte*, 8>& bptrs,
                                                       __m256i                                bswap_mask) noexcept
      {
         __m256i W[64];
         for (int g = 0; g < 4; ++g)
         {
            const int     off = g * 16;
            const __m128i lo0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(bptrs[0] + off));
            const __m128i hi0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(bptrs[4] + off));
            const __m256i r0  = _mm256_shuffle_epi8(_mm256_set_m128i(hi0, lo0), bswap_mask);

            const __m128i lo1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(bptrs[1] + off));
            const __m128i hi1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(bptrs[5] + off));
            const __m256i r1  = _mm256_shuffle_epi8(_mm256_set_m128i(hi1, lo1), bswap_mask);

            const __m128i lo2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(bptrs[2] + off));
            const __m128i hi2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(bptrs[6] + off));
            const __m256i r2  = _mm256_shuffle_epi8(_mm256_set_m128i(hi2, lo2), bswap_mask);

            const __m128i lo3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(bptrs[3] + off));
            const __m128i hi3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(bptrs[7] + off));
            const __m256i r3  = _mm256_shuffle_epi8(_mm256_set_m128i(hi3, lo3), bswap_mask);

            const __m256i t0 = _mm256_unpacklo_epi32(r0, r1);
            const __m256i t1 = _mm256_unpacklo_epi32(r2, r3);
            const __m256i t2 = _mm256_unpackhi_epi32(r0, r1);
            const __m256i t3 = _mm256_unpackhi_epi32(r2, r3);

            W[g * 4 + 0] = _mm256_unpacklo_epi64(t0, t1);
            W[g * 4 + 1] = _mm256_unpackhi_epi64(t0, t1);
            W[g * 4 + 2] = _mm256_unpacklo_epi64(t2, t3);
            W[g * 4 + 3] = _mm256_unpackhi_epi64(t2, t3);
         }

         for (int t = 16; t < 64; ++t)
         {
            const __m256i w15 = W[t - 15];
            const __m256i s0  = _mm256_xor_si256(
                _mm256_xor_si256(rotr_avx2(w15, 7), rotr_avx2(w15, 18)),
                _mm256_srli_epi32(w15, 3));
            const __m256i w2 = W[t - 2];
            const __m256i s1 = _mm256_xor_si256(
                _mm256_xor_si256(rotr_avx2(w2, 17), rotr_avx2(w2, 19)),
                _mm256_srli_epi32(w2, 10));
            W[t] = _mm256_add_epi32(_mm256_add_epi32(W[t - 16], s0),
                                    _mm256_add_epi32(W[t - 7], s1));
         }

         __m256i a = state[0], b = state[1], c = state[2], d = state[3];
         __m256i e = state[4], f = state[5], g = state[6], h = state[7];

         for (int t = 0; t < 64; ++t)
         {
            const __m256i S1 = _mm256_xor_si256(
                _mm256_xor_si256(rotr_avx2(e, 6), rotr_avx2(e, 11)), rotr_avx2(e, 25));
            const __m256i ch =
                _mm256_xor_si256(_mm256_and_si256(e, f), _mm256_andnot_si256(e, g));
            const __m256i kv    = _mm256_set1_epi32(static_cast<int>(kSha256K[t]));
            const __m256i temp1 = _mm256_add_epi32(
                _mm256_add_epi32(h, S1), _mm256_add_epi32(ch, _mm256_add_epi32(kv, W[t])));
            const __m256i S0 = _mm256_xor_si256(
                _mm256_xor_si256(rotr_avx2(a, 2), rotr_avx2(a, 13)), rotr_avx2(a, 22));
            const __m256i maj = _mm256_xor_si256(
                _mm256_xor_si256(_mm256_and_si256(a, b), _mm256_and_si256(a, c)),
                _mm256_and_si256(b, c));
            const __m256i temp2 = _mm256_add_epi32(S0, maj);

            h = g;
            g = f;
            f = e;
            e = _mm256_add_epi32(d, temp1);
            d = c;
            c = b;
            b = a;
            a = _mm256_add_epi32(temp1, temp2);
         }

         state[0] = _mm256_add_epi32(state[0], a);
         state[1] = _mm256_add_epi32(state[1], b);
         state[2] = _mm256_add_epi32(state[2], c);
         state[3] = _mm256_add_epi32(state[3], d);
         state[4] = _mm256_add_epi32(state[4], e);
         state[5] = _mm256_add_epi32(state[5], f);
         state[6] = _mm256_add_epi32(state[6], g);
         state[7] = _mm256_add_epi32(state[7], h);
      }

      [[gnu::target("avx2")]] void sha256_x8_avx2(const std::array<const std::byte*, 8>& ptrs,
                                                  std::size_t                           len,
                                                  std::array<Checksum256, 8>&           outs) noexcept
      {
         __m256i state[8];
         for (int i = 0; i < 8; ++i)
            state[i] = _mm256_set1_epi32(static_cast<int>(kSha256IV[i]));

         const __m256i bswap_mask = _mm256_set_epi8(
             12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3, 12, 13, 14, 15, 8, 9, 10, 11,
             4, 5, 6, 7, 0, 1, 2, 3);

         const std::size_t full_blocks = len / 64;
         for (std::size_t blk = 0; blk < full_blocks; ++blk)
         {
            std::array<const std::byte*, 8> bptrs{};
            const std::size_t               off = blk * 64;
            for (int l = 0; l < 8; ++l)
               bptrs[l] = ptrs[l] + off;
            compress_block_avx2(state, bptrs, bswap_mask);
         }

         const std::size_t   rem         = len - full_blocks * 64;
         const std::size_t   tail_blocks = (rem + 1 + 8 <= 64) ? 1 : 2;
         const std::uint64_t bit_len     = static_cast<std::uint64_t>(len) * 8ull;
         alignas(32) std::byte tail[8][128]{};
         for (int l = 0; l < 8; ++l)
         {
            if (rem > 0)
               std::memcpy(tail[l], ptrs[l] + full_blocks * 64, rem);
            tail[l][rem]              = std::byte{0x80};
            const std::size_t len_off = tail_blocks * 64 - 8;
            for (int b = 0; b < 8; ++b)
               tail[l][len_off + b] = static_cast<std::byte>((bit_len >> ((7 - b) * 8)) & 0xFFu);
         }

         for (std::size_t tb = 0; tb < tail_blocks; ++tb)
         {
            std::array<const std::byte*, 8> bptrs{};
            for (int l = 0; l < 8; ++l)
               bptrs[l] = tail[l] + tb * 64;
            compress_block_avx2(state, bptrs, bswap_mask);
         }

         alignas(32) std::uint32_t out_words[8][8]{};
         for (int j = 0; j < 8; ++j)
         {
            const __m256i be = _mm256_shuffle_epi8(state[j], bswap_mask);
            _mm256_store_si256(reinterpret_cast<__m256i*>(out_words[j]), be);
         }
         for (int l = 0; l < 8; ++l)
         {
            for (int j = 0; j < 8; ++j)
               std::memcpy(outs[l].data() + j * 4, &out_words[j][l], 4);
         }
      }

      bool runtime_supports_avx2() noexcept
      {
         static const bool ok = []()
         {
            __builtin_cpu_init();
            return __builtin_cpu_supports("avx2") != 0;
         }();
         return ok;
      }
#elif defined(VERITRIE_HAS_ARM64_NEON_TARGET)
      constexpr std::uint32_t kNeonSha256K[64] = {
          0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
          0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
          0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
          0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
          0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
          0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
          0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
          0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
      };

      template <int N>
      inline uint32x4_t rotr_neon(uint32x4_t x) noexcept
      {
         return vorrq_u32(vshrq_n_u32(x, N), vshlq_n_u32(x, 32 - N));
      }

      inline uint32x4_t bswap32_neon(uint32x4_t x) noexcept
      {
         return vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u32(x)));
      }

      inline void compress_block_neon(uint32x4_t                             state[8],
                                      const std::array<const std::byte*, 4>& blk_ptrs) noexcept
      {
         uint32x4_t W[64];
         alignas(16) std::uint32_t lane_words[4];
         for (int t = 0; t < 16; ++t)
         {
            for (int l = 0; l < 4; ++l)
               std::memcpy(&lane_words[l], blk_ptrs[l] + t * 4, 4);
            W[t] = bswap32_neon(vld1q_u32(lane_words));
         }
         for (int t = 16; t < 64; ++t)
         {
            const uint32x4_t w15 = W[t - 15];
            const uint32x4_t w2  = W[t - 2];
            const uint32x4_t s0  = veorq_u32(
                veorq_u32(rotr_neon<7>(w15), rotr_neon<18>(w15)), vshrq_n_u32(w15, 3));
            const uint32x4_t s1  = veorq_u32(
                veorq_u32(rotr_neon<17>(w2), rotr_neon<19>(w2)), vshrq_n_u32(w2, 10));
            W[t] = vaddq_u32(vaddq_u32(W[t - 16], s0), vaddq_u32(W[t - 7], s1));
         }

         uint32x4_t a = state[0], b = state[1], c = state[2], d = state[3];
         uint32x4_t e = state[4], f = state[5], g = state[6], h = state[7];

         for (int t = 0; t < 64; ++t)
         {
            const uint32x4_t S1 = veorq_u32(
                veorq_u32(rotr_neon<6>(e), rotr_neon<11>(e)), rotr_neon<25>(e));
            const uint32x4_t ch = vbslq_u32(e, f, g);
            const uint32x4_t kv = vdupq_n_u32(kNeonSha256K[t]);
            const uint32x4_t temp1 =
                vaddq_u32(vaddq_u32(h, S1), vaddq_u32(ch, vaddq_u32(kv, W[t])));
            const uint32x4_t S0 = veorq_u32(
                veorq_u32(rotr_neon<2>(a), rotr_neon<13>(a)), rotr_neon<22>(a));
            const uint32x4_t maj = veorq_u32(
                veorq_u32(vandq_u32(a, b), vandq_u32(a, c)), vandq_u32(b, c));
            const uint32x4_t temp2 = vaddq_u32(S0, maj);

            h = g;
            g = f;
            f = e;
            e = vaddq_u32(d, temp1);
            d = c;
            c = b;
            b = a;
            a = vaddq_u32(temp1, temp2);
         }

         state[0] = vaddq_u32(state[0], a);
         state[1] = vaddq_u32(state[1], b);
         state[2] = vaddq_u32(state[2], c);
         state[3] = vaddq_u32(state[3], d);
         state[4] = vaddq_u32(state[4], e);
         state[5] = vaddq_u32(state[5], f);
         state[6] = vaddq_u32(state[6], g);
         state[7] = vaddq_u32(state[7], h);
      }

      inline void sha256_x4_neon(const std::array<const std::byte*, 4>& ptrs,
                                 std::size_t                            len,
                                 std::array<Checksum256, 4>&            outs) noexcept
      {
         uint32x4_t state[8] = {
             vdupq_n_u32(0x6a09e667u), vdupq_n_u32(0xbb67ae85u),
             vdupq_n_u32(0x3c6ef372u), vdupq_n_u32(0xa54ff53au),
             vdupq_n_u32(0x510e527fu), vdupq_n_u32(0x9b05688cu),
             vdupq_n_u32(0x1f83d9abu), vdupq_n_u32(0x5be0cd19u),
         };

         const std::size_t full_blocks = len / 64;
         for (std::size_t blk = 0; blk < full_blocks; ++blk)
         {
            std::array<const std::byte*, 4> bptrs{};
            const std::size_t               off = blk * 64;
            for (int l = 0; l < 4; ++l)
               bptrs[l] = ptrs[l] + off;
            compress_block_neon(state, bptrs);
         }

         const std::size_t   rem         = len - full_blocks * 64;
         const std::size_t   tail_blocks = (rem + 1 + 8 <= 64) ? 1 : 2;
         const std::uint64_t bit_len     = static_cast<std::uint64_t>(len) * 8ull;
         alignas(16) std::byte tail[4][128]{};
         for (int l = 0; l < 4; ++l)
         {
            if (rem > 0)
               std::memcpy(tail[l], ptrs[l] + full_blocks * 64, rem);
            tail[l][rem]              = std::byte{0x80};
            const std::size_t len_off = tail_blocks * 64 - 8;
            for (int b = 0; b < 8; ++b)
               tail[l][len_off + b] = static_cast<std::byte>((bit_len >> ((7 - b) * 8)) & 0xFFu);
         }
         for (std::size_t tb = 0; tb < tail_blocks; ++tb)
         {
            std::array<const std::byte*, 4> bptrs{};
            for (int l = 0; l < 4; ++l)
               bptrs[l] = tail[l] + tb * 64;
            compress_block_neon(state, bptrs);
         }

         alignas(16) std::uint32_t out_words[8][4]{};
         for (int j = 0; j < 8; ++j)
            vst1q_u32(out_words[j], bswap32_neon(state[j]));
         for (int l = 0; l < 4; ++l)
         {
            for (int j = 0; j < 8; ++j)
               std::memcpy(outs[l].data() + j * 4, &out_words[j][l], 4);
         }
      }
#endif

      class ChunkWorkerPool
      {
        public:
         struct Job
         {
            std::atomic<std::size_t>                next{0};
            std::size_t                             total{0};
            std::size_t                             max_participants{1};
            std::atomic<std::size_t>                active_participants{0};
            const std::function<void(std::size_t)>* fn{nullptr};
            std::mutex                              done_mtx{};
            std::condition_variable                 done_cv{};
         };

         static ChunkWorkerPool& instance()
         {
            static ChunkWorkerPool pool;
            return pool;
         }

         void parallel_for(std::size_t                             total,
                           std::size_t                             max_workers,
                           const std::function<void(std::size_t)>& fn)
         {
            if (total == 0)
               return;
            if (max_workers <= 1 || total == 1)
            {
               for (std::size_t i = 0; i < total; ++i)
                  fn(i);
               return;
            }

            Job job;
            job.total            = total;
            job.max_participants = max_workers;
            job.fn               = &fn;
            job.active_participants.store(1, std::memory_order_release);

            {
               std::lock_guard lk{_mtx};
               _jobs.push_back(&job);
            }
            _cv.notify_all();

            while (true)
            {
               const std::size_t k = job.next.fetch_add(1, std::memory_order_relaxed);
               if (k >= total)
                  break;
               fn(k);
            }

            {
               std::lock_guard lk{_mtx};
               auto            it = std::find(_jobs.begin(), _jobs.end(), &job);
               if (it != _jobs.end())
                  _jobs.erase(it);
            }

            {
               std::unique_lock dlk{job.done_mtx};
               job.active_participants.fetch_sub(1, std::memory_order_acq_rel);
               job.done_cv.wait(dlk, [&]() {
                  return job.active_participants.load(std::memory_order_acquire) == 0;
               });
            }
         }

         ~ChunkWorkerPool()
         {
            {
               std::lock_guard lk{_mtx};
               _stop = true;
            }
            _cv.notify_all();
            for (auto& w : _workers)
            {
               if (w.joinable())
                  w.join();
            }
         }

        private:
         ChunkWorkerPool()
         {
            const std::size_t hw =
                std::min<std::size_t>(16, std::max<std::size_t>(1, std::thread::hardware_concurrency()));
            const std::size_t count = hw > 1 ? (hw - 1) : 1;
            _workers.reserve(count);
            for (std::size_t i = 0; i < count; ++i)
               _workers.emplace_back([this]() { worker_loop(); });
         }

         void worker_loop()
         {
            while (true)
            {
               Job* job = nullptr;
               {
                  std::unique_lock lk{_mtx};
                  _cv.wait(lk, [&]() {
                     if (_stop)
                        return true;
                     for (Job* candidate : _jobs)
                     {
                        if (candidate->next.load(std::memory_order_relaxed) < candidate->total &&
                            candidate->active_participants.load(std::memory_order_relaxed) <
                                candidate->max_participants)
                        {
                           return true;
                        }
                     }
                     return false;
                  });
                  if (_stop)
                     return;
                  for (Job* candidate : _jobs)
                  {
                     if (candidate->next.load(std::memory_order_relaxed) < candidate->total &&
                         candidate->active_participants.load(std::memory_order_relaxed) <
                             candidate->max_participants)
                     {
                        candidate->active_participants.fetch_add(1, std::memory_order_acq_rel);
                        job = candidate;
                        break;
                     }
                  }
               }

               if (!job)
                  continue;

               while (true)
               {
                  const std::size_t k = job->next.fetch_add(1, std::memory_order_relaxed);
                  if (k >= job->total)
                     break;
                  (*job->fn)(k);
               }

               std::lock_guard dlk{job->done_mtx};
               if (job->active_participants.fetch_sub(1, std::memory_order_acq_rel) == 1)
                  job->done_cv.notify_all();
            }
         }

         std::mutex               _mtx;
         std::condition_variable  _cv;
         std::deque<Job*>         _jobs;
         std::vector<std::thread> _workers;
         bool                     _stop = false;
      };

      SnapshotMerkleManifest compute_chunked_with_size(std::span<const std::byte> payload,
                                                       std::size_t                chunk_bytes,
                                                       std::size_t                worker_threads)
      {
         const std::size_t safe_chunk = std::max<std::size_t>(4096, chunk_bytes);
         const std::size_t num_chunks =
             payload.empty() ? 1 : (payload.size() + safe_chunk - 1) / safe_chunk;

         std::vector<Checksum256> leaf_hashes(num_chunks);

         const std::size_t full_chunks = payload.size() / safe_chunk;
#ifdef VERITRIE_HAS_X86_AVX2_TARGET
         constexpr std::size_t kSimdLanes = 8;
         const std::size_t     simd_groups = runtime_supports_avx2() ? (full_chunks / kSimdLanes) : 0;
#elif defined(VERITRIE_HAS_ARM64_NEON_TARGET)
         constexpr std::size_t kSimdLanes  = 4;
         const std::size_t     simd_groups = full_chunks / kSimdLanes;
#else
         constexpr std::size_t kSimdLanes  = 1;
         const std::size_t     simd_groups = 0;
#endif
         const std::size_t simd_covered = simd_groups * kSimdLanes;
         const std::size_t rem_chunks   = num_chunks - simd_covered;
         const std::size_t total_tasks  = simd_groups + rem_chunks;
         const std::size_t threads      = std::max<std::size_t>(1, worker_threads);

         auto run_task = [&](std::size_t task_idx)
         {
            if (task_idx < simd_groups)
            {
#ifdef VERITRIE_HAS_X86_AVX2_TARGET
               const std::size_t               base_idx = task_idx * 8;
               std::array<const std::byte*, 8> ptrs{};
               for (int l = 0; l < 8; ++l)
                  ptrs[l] = payload.data() + (base_idx + static_cast<std::size_t>(l)) * safe_chunk;
               std::array<Checksum256, 8> raws{};
               sha256_x8_avx2(ptrs, safe_chunk, raws);
               for (std::size_t l = 0; l < 8; ++l)
               {
                  const std::size_t cidx = base_idx + l;
                  leaf_hashes[cidx]      = seal_chunk_leaf(cidx, safe_chunk, raws[l]);
               }
#elif defined(VERITRIE_HAS_ARM64_NEON_TARGET)
               const std::size_t               base_idx = task_idx * 4;
               std::array<const std::byte*, 4> ptrs{};
               for (int l = 0; l < 4; ++l)
                  ptrs[l] = payload.data() + (base_idx + static_cast<std::size_t>(l)) * safe_chunk;
               std::array<Checksum256, 4> raws{};
               sha256_x4_neon(ptrs, safe_chunk, raws);
               for (std::size_t l = 0; l < 4; ++l)
               {
                  const std::size_t cidx = base_idx + l;
                  leaf_hashes[cidx]      = seal_chunk_leaf(cidx, safe_chunk, raws[l]);
               }
#endif
            }
            else
            {
               const std::size_t cidx   = simd_covered + (task_idx - simd_groups);
               const std::size_t off    = cidx * safe_chunk;
               const std::size_t clen   = off < payload.size()
                                              ? std::min(safe_chunk, payload.size() - off)
                                              : 0;
               const auto        slice  = clen > 0 ? payload.subspan(off, clen)
                                                   : std::span<const std::byte>{};
               leaf_hashes[cidx]        = seal_chunk_leaf(cidx, clen, hash_raw_sha256(slice));
            }
         };

         ChunkWorkerPool::instance().parallel_for(total_tasks, threads, run_task);

         const Checksum256 top  = fold_chunk_tree(leaf_hashes);
         const Checksum256 root = seal_chunked_root(payload.size(), safe_chunk, top);

         return SnapshotMerkleManifest{
             .strategy      = SnapshotHashStrategy::ChunkedTree,
             .payload_bytes = payload.size(),
             .chunk_bytes   = safe_chunk,
             .root          = root,
             .chunk_hashes  = std::move(leaf_hashes),
         };
      }
   }  // namespace

   std::size_t SnapshotMerkleManifest::metadata_bytes() const noexcept
   {
      if (strategy == SnapshotHashStrategy::FlatSha256 || chunk_hashes.empty())
         return 32u;
      return 16u + chunk_hashes.size() * 32u;
   }

   SnapshotMerkleManifest compute_snapshot_manifest(std::span<const std::byte> payload,
                                                    const ChunkedMerkleConfig& cfg)
   {
      if (payload.size() < cfg.min_chunked_bytes)
      {
         return SnapshotMerkleManifest{
             .strategy      = SnapshotHashStrategy::FlatSha256,
             .payload_bytes = payload.size(),
             .chunk_bytes   = 0,
             .root          = hash_flat_snapshot(payload),
             .chunk_hashes  = {},
         };
      }

      const std::size_t chunk_sz = payload.size() >= cfg.large_payload_threshold
                                       ? cfg.large_chunk_bytes
                                       : cfg.small_chunk_bytes;
      return compute_chunked_with_size(payload, chunk_sz, cfg.worker_threads);
   }

   bool verify_snapshot_manifest(std::span<const std::byte>     payload,
                                 const SnapshotMerkleManifest& manifest)
   {
      if (manifest.payload_bytes != payload.size())
         return false;

      if (manifest.strategy == SnapshotHashStrategy::FlatSha256)
      {
         return manifest.chunk_hashes.empty() && hash_flat_snapshot(payload) == manifest.root;
      }

      if (manifest.chunk_bytes < 4096)
         return false;

      const auto recomputed = compute_chunked_with_size(payload, manifest.chunk_bytes, 4);
      return recomputed.root == manifest.root && recomputed.chunk_hashes == manifest.chunk_hashes;
   }

   SnapshotDeltaPlan plan_snapshot_delta(const SnapshotMerkleManifest& baseline,
                                         const SnapshotMerkleManifest& target,
                                         const ChunkedMerkleConfig&    cfg)
   {
      SnapshotDeltaPlan plan;
      plan.full_bytes = target.payload_bytes;

      if (baseline.strategy != SnapshotHashStrategy::ChunkedTree ||
          target.strategy != SnapshotHashStrategy::ChunkedTree ||
          baseline.chunk_bytes != target.chunk_bytes || target.chunk_bytes == 0 ||
          target.chunk_hashes.empty())
      {
         plan.use_delta_sync = false;
         plan.dirty_bps      = target.payload_bytes == 0 ? 0u : 10000u;
         plan.wire_bytes     = target.payload_bytes;
         return plan;
      }

      const std::size_t total_chunks = target.chunk_hashes.size();
      std::size_t       dirty_bytes  = 0;
      for (std::size_t i = 0; i < total_chunks; ++i)
      {
         if (i >= baseline.chunk_hashes.size() ||
             baseline.chunk_hashes[i] != target.chunk_hashes[i])
         {
            plan.dirty_chunk_indices.push_back(static_cast<std::uint32_t>(i));
            const std::size_t off = i * target.chunk_bytes;
            const std::size_t len =
                off < target.payload_bytes ? std::min(target.chunk_bytes, target.payload_bytes - off)
                                           : 0;
            dirty_bytes += len;
         }
      }

      plan.dirty_bps =
          plan.dirty_chunk_indices.empty()
              ? 0u
              : static_cast<std::uint32_t>(
                    (plan.dirty_chunk_indices.size() * 10000ULL + total_chunks - 1) / total_chunks);
      plan.wire_bytes = target.metadata_bytes() + dirty_bytes;
      plan.use_delta_sync =
          (plan.dirty_bps <= cfg.max_delta_dirty_bps) && (plan.wire_bytes < target.payload_bytes);
      return plan;
   }
}  // namespace veritrie
