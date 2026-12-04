#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "cache_ext_lib.bpf.h"
#include "dir_watcher.bpf.h"

char _license[] SEC("license") = "GPL";

#define ENOENT 2 /* include/uapi/asm-generic/errno-base.h */
#define MAX_FREQ 3

/*
 * Frozen parameters for as3fifo-v1 (Kelas Generik — 100% equal signals to cache_ext_s3fifo):
 * - 2 lists (small_list, main_list), 100% bpf_cache_ext_list_iterate_extended (zero sampling race)
 * - Fixed 5 bugs of cache_ext_s3fifo (dirty/writeback in_main drift, main ghost pollution,
 *   per-CPU ghost fragmentation, redundant inode_watchlist lookup + unconditional atomic on hit,
 *   4-pass main eviction stall)
 * - Adaptive small_list target [5%..25%] + Looping-Scan Guard driven strictly by generic
 *   ghost_hits and epoch-based in-cache reuse counters.
 */
#define SMALL_PCT_INIT 10
#define SMALL_PCT_MIN 5
#define SMALL_PCT_MAX 25
#define SMALL_PCT_STEP 2
#define GHOST_HIGH_PCT 20
#define GHOST_LOW_PCT 5
#define GUARD_MAIN_MIN_NUM 7
#define GUARD_MAIN_MIN_DEN 10
#define GUARD_GHOST_MIN_PCT 35
#define GUARD_REUSE_MAX_PCT 10
#define GUARD_EXIT_SMALL_REUSE_PCT 15
#define GUARD_IDLE_WINDOWS_EXIT 3
#define GUARD_MIN_SMALL_PAGES 64

// Set from userspace loader (in 4KiB pages). Identical to cache_ext_s3fifo.
const volatile size_t cache_size = 0;

struct folio_metadata {
	u8 freq;       // 0..3 (0=added, 1=first read, 2..3=reused)
	u8 in_main;    // 0=small_list, 1=main_list
	u8 last_epoch; // low 8 bits of global_epoch when last reused
	u8 pad;
};

struct ghost_entry {
	u64 address_space;
	u64 offset;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, u64);
	__type(value, struct folio_metadata);
	__uint(max_entries, 4000000);
} folio_metadata_map SEC(".maps");

// Common LRU hash (full cache_size effective capacity across all CPUs; only touched on miss/evict)
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ghost_entry);
	__type(value, u8);
} ghost_map SEC(".maps");

static u64 main_list;
static u64 small_list;

// List size trackers (kept consistent across all transitions)
static s64 small_list_size = 0;
static s64 main_list_size = 0;

// Adaptive controller state (updated only on slow eviction-window boundary)
static u64 global_epoch = 1;
static u64 small_pct = SMALL_PCT_INIT;
static u64 scan_guard_mode = 0;
static u64 guard_idle_windows = 0;
static u64 adapt_lock = 0;

// Window counters
static u64 win_evictions = 0;
static u64 win_evicted_small = 0;
static u64 win_ghost_hits = 0;
static u64 win_added = 0;
static u64 win_small_reused = 0;
static u64 win_main_reused = 0;

// Diagnostic telemetry (read by userspace loader on exit only)
__u64 stat_guard_activations = 0;
__u64 stat_guard_deactivations = 0;
__u64 stat_windows = 0;
__u64 stat_final_small_pct = SMALL_PCT_INIT;
__u64 stat_final_guard_mode = 0;

static inline bool is_folio_relevant(struct folio *folio)
{
	if (!folio || !folio->mapping || !folio->mapping->host)
		return false;

	return inode_in_watchlist(folio->mapping->host->i_ino);
}

static inline struct folio_metadata *get_folio_metadata(struct folio *folio)
{
	u64 key = (u64)folio;
	return bpf_map_lookup_elem(&folio_metadata_map, &key);
}

static inline bool folio_in_ghost(struct folio *folio)
{
	struct ghost_entry key = {
		.address_space = (u64)folio->mapping->host,
		.offset = folio->index,
	};
	return bpf_map_delete_elem(&ghost_map, &key) != -ENOENT;
}

static inline void maybe_adapt_window(void)
{
	u64 window_size = cache_size >> 1; // cache_size / 2
	if (window_size < 2048)
		window_size = 2048;

	if (READ_ONCE(win_evictions) < window_size)
		return;

	// Non-blocking try-lock so concurrent reclaimers never spin
	if (!__sync_bool_compare_and_swap(&adapt_lock, 0, 1))
		return;

	u64 ev = __sync_lock_test_and_set(&win_evictions, 0);
	if (ev < window_size) {
		WRITE_ONCE(adapt_lock, 0);
		return;
	}

	u64 ev_s = __sync_lock_test_and_set(&win_evicted_small, 0);
	u64 gh = __sync_lock_test_and_set(&win_ghost_hits, 0);
	u64 ad = __sync_lock_test_and_set(&win_added, 0);
	u64 sr = __sync_lock_test_and_set(&win_small_reused, 0);
	u64 mr = __sync_lock_test_and_set(&win_main_reused, 0);

	__sync_fetch_and_add(&global_epoch, 1);
	__sync_fetch_and_add(&stat_windows, 1);

	u64 cur_guard = READ_ONCE(scan_guard_mode);
	s64 m_sz = READ_ONCE(main_list_size);

	if (cur_guard == 0) {
		bool main_ready = (m_sz > 0) &&
				  ((u64)m_sz * GUARD_MAIN_MIN_DEN >= cache_size * GUARD_MAIN_MIN_NUM);
		bool high_ghost = (ad > 0) && (gh * 100 >= ad * GUARD_GHOST_MIN_PCT);
		bool low_reuse = ((sr + mr) * 100 <= ev * GUARD_REUSE_MAX_PCT);

		if (main_ready && high_ghost && low_reuse) {
			WRITE_ONCE(scan_guard_mode, 1);
			WRITE_ONCE(guard_idle_windows, 0);
			__sync_fetch_and_add(&stat_guard_activations, 1);
			WRITE_ONCE(stat_final_guard_mode, 1);
		} else if (ev_s >= 256) {
			u64 pct = READ_ONCE(small_pct);
			if (gh * 100 > ev_s * GHOST_HIGH_PCT) {
				if (pct + SMALL_PCT_STEP <= SMALL_PCT_MAX)
					pct += SMALL_PCT_STEP;
				else
					pct = SMALL_PCT_MAX;
			} else if (gh * 100 < ev_s * GHOST_LOW_PCT) {
				if (pct >= SMALL_PCT_MIN + SMALL_PCT_STEP)
					pct -= SMALL_PCT_STEP;
				else
					pct = SMALL_PCT_MIN;
			}
			WRITE_ONCE(small_pct, pct);
			WRITE_ONCE(stat_final_small_pct, pct);
		}
	} else {
		// Exit guard immediately if new locality appears in small_list
		bool small_hot = (sr * 100 >= ev * GUARD_EXIT_SMALL_REUSE_PCT);
		// Or exit if protected main_list stops producing hits for GUARD_IDLE_WINDOWS_EXIT windows
		bool main_active = (mr * 100 >= ev * 5);

		if (small_hot) {
			WRITE_ONCE(scan_guard_mode, 0);
			WRITE_ONCE(guard_idle_windows, 0);
			__sync_fetch_and_add(&stat_guard_deactivations, 1);
			WRITE_ONCE(stat_final_guard_mode, 0);
		} else if (main_active) {
			WRITE_ONCE(guard_idle_windows, 0);
		} else {
			u64 idle = READ_ONCE(guard_idle_windows) + 1;
			if (idle >= GUARD_IDLE_WINDOWS_EXIT) {
				WRITE_ONCE(scan_guard_mode, 0);
				WRITE_ONCE(guard_idle_windows, 0);
				__sync_fetch_and_add(&stat_guard_deactivations, 1);
				WRITE_ONCE(stat_final_guard_mode, 0);
			} else {
				WRITE_ONCE(guard_idle_windows, idle);
			}
		}
	}

	WRITE_ONCE(adapt_lock, 0);
}

s32 BPF_STRUCT_OPS_SLEEPABLE(guardfifo_v1_init, struct mem_cgroup *memcg)
{
	main_list = bpf_cache_ext_ds_registry_new_list(memcg);
	if (main_list == 0) {
		bpf_printk("guardfifo_v1: Failed to create main_list\n");
		return -1;
	}

	small_list = bpf_cache_ext_ds_registry_new_list(memcg);
	if (small_list == 0) {
		bpf_printk("guardfifo_v1: Failed to create small_list\n");
		return -1;
	}

	return 0;
}

/*
 * Normal small_list eviction callback:
 * opts.continue_list = main_list (tail).
 * Any folio returning CACHE_EXT_CONTINUE_ITER is physically moved to main_list by kernel,
 * so we ALWAYS set data->in_main = 1 before returning CONTINUE to keep counters drift-free.
 */
static int bpf_guardfifo_v1_small_normal_fn(int idx, struct cache_ext_list_node *a)
{
	struct folio_metadata *data = get_folio_metadata(a->folio);

	if (!folio_test_uptodate(a->folio) || !folio_test_lru(a->folio) ||
	    folio_test_dirty(a->folio) || folio_test_writeback(a->folio)) {
		if (data) {
			WRITE_ONCE(data->in_main, 1);
			WRITE_ONCE(data->freq, 0);
		}
		return CACHE_EXT_CONTINUE_ITER;
	}

	if (!data)
		return CACHE_EXT_EVICT_NODE;

	// Remember Linux filemap_read calls folio_mark_accessed once on the first read (freq=1),
	// so freq > 1 means at least one genuine re-access in cache.
	if (READ_ONCE(data->freq) > 1) {
		WRITE_ONCE(data->in_main, 1);
		return CACHE_EXT_CONTINUE_ITER;
	}

	return CACHE_EXT_EVICT_NODE;
}

/*
 * Looping-Scan Guard eviction callback on small_list (MRU from HEAD):
 * opts.continue_list = CACHE_EXT_ITERATE_SELF (tail), so skipped folios stay in small_list.
 */
static int bpf_guardfifo_v1_small_guard_fn(int idx, struct cache_ext_list_node *a)
{
	if (!folio_test_uptodate(a->folio) || !folio_test_lru(a->folio) ||
	    folio_test_dirty(a->folio) || folio_test_writeback(a->folio))
		return CACHE_EXT_CONTINUE_ITER;

	return CACHE_EXT_EVICT_NODE;
}

static int bpf_guardfifo_v1_main_pass0_fn(int idx, struct cache_ext_list_node *a)
{
	if (!folio_test_uptodate(a->folio) || !folio_test_lru(a->folio) ||
	    folio_test_dirty(a->folio) || folio_test_writeback(a->folio))
		return CACHE_EXT_CONTINUE_ITER;

	struct folio_metadata *data = get_folio_metadata(a->folio);
	if (!data)
		return CACHE_EXT_EVICT_NODE;

	u8 f = READ_ONCE(data->freq);
	if (f == 0)
		return CACHE_EXT_EVICT_NODE;

	WRITE_ONCE(data->freq, f - 1);
	return CACHE_EXT_CONTINUE_ITER;
}

static int bpf_guardfifo_v1_main_pass1_fn(int idx, struct cache_ext_list_node *a)
{
	if (!folio_test_uptodate(a->folio) || !folio_test_lru(a->folio) ||
	    folio_test_dirty(a->folio) || folio_test_writeback(a->folio))
		return CACHE_EXT_CONTINUE_ITER;

	struct folio_metadata *data = get_folio_metadata(a->folio);
	if (!data)
		return CACHE_EXT_EVICT_NODE;

	u8 f = READ_ONCE(data->freq);
	if (f <= 1) {
		WRITE_ONCE(data->freq, 0);
		return CACHE_EXT_EVICT_NODE;
	}

	WRITE_ONCE(data->freq, 0);
	return CACHE_EXT_CONTINUE_ITER;
}

static int bpf_guardfifo_v1_main_fallback_fn(int idx, struct cache_ext_list_node *a)
{
	if (!folio_test_uptodate(a->folio) || !folio_test_lru(a->folio) ||
	    folio_test_dirty(a->folio) || folio_test_writeback(a->folio))
		return CACHE_EXT_CONTINUE_ITER;

	struct folio_metadata *data = get_folio_metadata(a->folio);
	if (data)
		WRITE_ONCE(data->freq, 0);

	return CACHE_EXT_EVICT_NODE;
}

static void evict_main_bounded(struct cache_ext_eviction_ctx *eviction_ctx,
			       struct mem_cgroup *memcg)
{
	struct cache_ext_iterate_opts opts = {
		.continue_list = CACHE_EXT_ITERATE_SELF,
		.continue_mode = CACHE_EXT_ITERATE_TAIL,
		.evict_list = CACHE_EXT_ITERATE_SELF,
		.evict_mode = CACHE_EXT_ITERATE_TAIL,
	};

	if (bpf_cache_ext_list_iterate_extended(memcg, main_list,
						bpf_guardfifo_v1_main_pass0_fn,
						&opts, eviction_ctx) < 0)
		return;

	if (eviction_ctx->nr_folios_to_evict < eviction_ctx->request_nr_folios_to_evict) {
		if (bpf_cache_ext_list_iterate_extended(memcg, main_list,
							bpf_guardfifo_v1_main_pass1_fn,
							&opts, eviction_ctx) < 0)
			return;
	} else {
		return;
	}

	if (eviction_ctx->nr_folios_to_evict < eviction_ctx->request_nr_folios_to_evict) {
		bpf_cache_ext_list_iterate_extended(memcg, main_list,
						    bpf_guardfifo_v1_main_fallback_fn,
						    &opts, eviction_ctx);
	}
}

static void evict_small_normal(struct cache_ext_eviction_ctx *eviction_ctx,
			       struct mem_cgroup *memcg)
{
	struct cache_ext_iterate_opts opts = {
		.continue_list = main_list,
		.continue_mode = CACHE_EXT_ITERATE_TAIL,
		.evict_list = CACHE_EXT_ITERATE_SELF,
		.evict_mode = CACHE_EXT_ITERATE_TAIL,
	};

	if (bpf_cache_ext_list_iterate_extended(memcg, small_list,
						bpf_guardfifo_v1_small_normal_fn,
						&opts, eviction_ctx) < 0)
		return;

	if (opts.nr_folios_continue > 0) {
		if (__sync_sub_and_fetch(&small_list_size, (s64)opts.nr_folios_continue) < 0)
			WRITE_ONCE(small_list_size, 0);
		__sync_fetch_and_add(&main_list_size, (s64)opts.nr_folios_continue);
	}
}

static void evict_small_guard(struct cache_ext_eviction_ctx *eviction_ctx,
			      struct mem_cgroup *memcg)
{
	struct cache_ext_iterate_opts opts = {
		.continue_list = CACHE_EXT_ITERATE_SELF,
		.continue_mode = CACHE_EXT_ITERATE_TAIL,
		.evict_list = CACHE_EXT_ITERATE_SELF,
		.evict_mode = CACHE_EXT_ITERATE_TAIL,
	};

	bpf_cache_ext_list_iterate_extended(memcg, small_list,
					    bpf_guardfifo_v1_small_guard_fn,
					    &opts, eviction_ctx);
}

void BPF_STRUCT_OPS(guardfifo_v1_evict_folios, struct cache_ext_eviction_ctx *eviction_ctx,
		    struct mem_cgroup *memcg)
{
	maybe_adapt_window();

	if (READ_ONCE(scan_guard_mode) != 0) {
		if (READ_ONCE(small_list_size) > GUARD_MIN_SMALL_PAGES)
			evict_small_guard(eviction_ctx, memcg);
		if (eviction_ctx->nr_folios_to_evict < eviction_ctx->request_nr_folios_to_evict)
			evict_main_bounded(eviction_ctx, memcg);
		return;
	}

	s64 s_sz = READ_ONCE(small_list_size);
	s64 m_sz = READ_ONCE(main_list_size);
	u64 target_small = (cache_size * READ_ONCE(small_pct)) / 100;
	if (target_small < 64)
		target_small = 64;

	if (s_sz >= (s64)target_small || m_sz <= 2 * s_sz) {
		evict_small_normal(eviction_ctx, memcg);
		if (eviction_ctx->nr_folios_to_evict < eviction_ctx->request_nr_folios_to_evict)
			evict_main_bounded(eviction_ctx, memcg);
	} else {
		evict_main_bounded(eviction_ctx, memcg);
		if (eviction_ctx->nr_folios_to_evict < eviction_ctx->request_nr_folios_to_evict)
			evict_small_normal(eviction_ctx, memcg);
	}
}

/*
 * Fast-path hit handler:
 * - Single hash lookup (folio_metadata_map only; skips redundant inode_watchlist lookup
 *   since only relevant folios are inserted in guardfifo_v1_folio_added).
 * - Read-before-write zero-atomic fast exit for saturated hot pages in current epoch.
 */
void BPF_STRUCT_OPS(guardfifo_v1_folio_accessed, struct folio *folio)
{
	struct folio_metadata *data = get_folio_metadata(folio);
	if (!data)
		return;

	u8 f = READ_ONCE(data->freq);
	u8 cur_ep = (u8)READ_ONCE(global_epoch);
	u8 lep = READ_ONCE(data->last_epoch);

	// Fast exit: zero writes and zero atomics on already-hot pages in current epoch
	if (f >= MAX_FREQ && lep == cur_ep)
		return;

	if (f < MAX_FREQ)
		WRITE_ONCE(data->freq, f + 1);

	// Count genuine cache reuse (exclude the first filemap_read access where f==0 and lep==cur_ep)
	bool is_genuine_reuse = (f >= 1) || (lep != cur_ep);
	if (is_genuine_reuse && (lep != cur_ep || f == 1)) {
		if (lep != cur_ep)
			WRITE_ONCE(data->last_epoch, cur_ep);
		if (READ_ONCE(data->in_main))
			__sync_fetch_and_add(&win_main_reused, 1);
		else
			__sync_fetch_and_add(&win_small_reused, 1);
	}
}

void BPF_STRUCT_OPS(guardfifo_v1_folio_evicted, struct folio *folio)
{
	u64 key = (u64)folio;
	struct folio_metadata *data = bpf_map_lookup_elem(&folio_metadata_map, &key);
	if (!data)
		return;

	u8 in_main = READ_ONCE(data->in_main);

	if (in_main) {
		if (__sync_sub_and_fetch(&main_list_size, 1) < 0)
			WRITE_ONCE(main_list_size, 0);
	} else {
		if (__sync_sub_and_fetch(&small_list_size, 1) < 0)
			WRITE_ONCE(small_list_size, 0);
		__sync_fetch_and_add(&win_evicted_small, 1);

		// Only small_list evictions enter ghost_map (prevents main_list pollution)
		if (folio && folio->mapping && folio->mapping->host) {
			struct ghost_entry ghost_key = {
				.address_space = (u64)folio->mapping->host,
				.offset = folio->index,
			};
			u8 ghost_val = 0;
			bpf_map_update_elem(&ghost_map, &ghost_key, &ghost_val, BPF_ANY);
		}
	}

	__sync_fetch_and_add(&win_evictions, 1);
	bpf_map_delete_elem(&folio_metadata_map, &key);
}

void BPF_STRUCT_OPS(guardfifo_v1_folio_added, struct folio *folio)
{
	if (!is_folio_relevant(folio))
		return;

	u64 key = (u64)folio;
	u8 cur_ep = (u8)READ_ONCE(global_epoch);
	struct folio_metadata new_meta = {
		.freq = 0,
		.in_main = 0,
		.last_epoch = cur_ep,
		.pad = 0,
	};

	__sync_fetch_and_add(&win_added, 1);

	if (READ_ONCE(scan_guard_mode) != 0) {
		// In Looping-Scan Guard mode: add new folios to HEAD of small_list so
		// head-eviction acts as MRU, preserving main_list + small_list tail (~95% cache).
		if (bpf_cache_ext_list_add(small_list, folio))
			return;
		if (bpf_map_update_elem(&folio_metadata_map, &key, &new_meta, BPF_ANY)) {
			bpf_cache_ext_list_del(folio);
			return;
		}
		__sync_fetch_and_add(&small_list_size, 1);
		return;
	}

	u64 list_to_add;
	if (folio_in_ghost(folio)) {
		__sync_fetch_and_add(&win_ghost_hits, 1);
		list_to_add = main_list;
		new_meta.in_main = 1;
	} else {
		list_to_add = small_list;
		new_meta.in_main = 0;
	}

	if (bpf_cache_ext_list_add_tail(list_to_add, folio))
		return;

	if (bpf_map_update_elem(&folio_metadata_map, &key, &new_meta, BPF_ANY)) {
		bpf_cache_ext_list_del(folio);
		return;
	}

	if (new_meta.in_main)
		__sync_fetch_and_add(&main_list_size, 1);
	else
		__sync_fetch_and_add(&small_list_size, 1);
}

SEC(".struct_ops.link")
struct cache_ext_ops guardfifo_v1_ops = {
	.init = (void *)guardfifo_v1_init,
	.evict_folios = (void *)guardfifo_v1_evict_folios,
	.folio_accessed = (void *)guardfifo_v1_folio_accessed,
	.folio_evicted = (void *)guardfifo_v1_folio_evicted,
	.folio_added = (void *)guardfifo_v1_folio_added,
};
