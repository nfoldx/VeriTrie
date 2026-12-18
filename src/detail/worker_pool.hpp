#pragma once

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

namespace veritrie::detail
{
   class WorkerPool
   {
     public:
      struct Job
      {
         std::atomic<std::size_t>         next{0};
         std::size_t                      total{0};
         std::size_t                      max_participants{1};
         std::atomic<std::size_t>         active_participants{0};
         const std::function<void(std::size_t)>* fn{nullptr};
         std::mutex                       done_mtx{};
         std::condition_variable          done_cv{};
      };

      template <typename Tag>
      static WorkerPool& instance()
      {
         static WorkerPool pool;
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

      ~WorkerPool()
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
      WorkerPool()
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
}  // namespace veritrie::detail
