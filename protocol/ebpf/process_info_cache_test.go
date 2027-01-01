//go:build with_ebpf && (linux || android)

package ebpf

import (
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

func TestProcessInfoCacheLifetime(t *testing.T) {
	cache := newProcessInfoCache()
	now := time.Unix(100, 0)
	key := processInfoCacheKey{processID: 42, userID: 1000}
	info := &adapter.ConnectionOwner{ProcessID: 42, UserId: 1000, ProcessPaths: []string{"/bin/client"}, PackageNames: []string{"client"}}
	cache.storeLocked(key, info, nil, now)

	loaded, err, ok := cache.loadLocked(key, now.Add(processInfoCacheLifetime/2))
	if !ok || err != nil || loaded != info {
		t.Fatalf("cache load = (%v, %v, %t), want stored process info", loaded, err, ok)
	}
	if _, _, ok = cache.loadLocked(key, now.Add(processInfoCacheLifetime)); ok {
		t.Fatal("expired process info remained cached")
	}
}

func TestProcessInfoCacheReusesFailedLookup(t *testing.T) {
	cache := newProcessInfoCache()
	key := processInfoCacheKey{processID: 42, userID: 1000}
	info := &adapter.ConnectionOwner{ProcessID: 42, UserId: 1000}
	wantErr := errors.New("process exited")
	var lookupCount int
	resolve := func() (*adapter.ConnectionOwner, error) {
		lookupCount++
		return info, wantErr
	}

	firstInfo, firstErr, firstResolved := cache.loadOrResolve(key, resolve)
	secondInfo, secondErr, secondResolved := cache.loadOrResolve(key, resolve)
	if firstInfo != info || !errors.Is(firstErr, wantErr) || !firstResolved {
		t.Fatalf("first lookup = (%v, %v, %t), want resolved failure", firstInfo, firstErr, firstResolved)
	}
	if secondInfo != info || !errors.Is(secondErr, wantErr) || secondResolved {
		t.Fatalf("second lookup = (%v, %v, %t), want cached failure", secondInfo, secondErr, secondResolved)
	}
	if lookupCount != 1 {
		t.Fatalf("process resolver called %d times, want 1", lookupCount)
	}
}

func TestProcessInfoNegativeCacheLifetime(t *testing.T) {
	cache := newProcessInfoCache()
	now := time.Unix(100, 0)
	key := processInfoCacheKey{processID: 42, userID: 1000}
	info := &adapter.ConnectionOwner{ProcessID: 42, UserId: 1000}
	wantErr := errors.New("process exited")
	cache.storeLocked(key, info, wantErr, now)

	loaded, err, ok := cache.loadLocked(key, now.Add(processInfoNegativeCacheLifetime/2))
	if !ok || !errors.Is(err, wantErr) || loaded != info {
		t.Fatalf("negative cache load = (%v, %v, %t), want stored partial process info and error", loaded, err, ok)
	}
	if _, _, ok = cache.loadLocked(key, now.Add(processInfoNegativeCacheLifetime)); ok {
		t.Fatal("expired negative process info remained cached")
	}
}

func TestProcessInfoCacheIsBounded(t *testing.T) {
	cache := newProcessInfoCache()
	now := time.Unix(100, 0)
	info := &adapter.ConnectionOwner{ProcessPaths: []string{"/bin/client"}}
	for processID := uint32(0); processID < processInfoCacheCapacity+32; processID++ {
		cache.storeLocked(processInfoCacheKey{processID: processID}, info, nil, now)
	}
	cache.access.Lock()
	size := len(cache.entries)
	cache.access.Unlock()
	if size > processInfoCacheCapacity {
		t.Fatalf("cache size = %d, want <= %d", size, processInfoCacheCapacity)
	}
}

func TestProcessInfoCacheCombinesConcurrentMisses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const callers = 32
		cache := newProcessInfoCache()
		key := processInfoCacheKey{processID: 42, userID: 1000}
		info := &adapter.ConnectionOwner{ProcessID: 42, UserId: 1000, ProcessPaths: []string{"/bin/client"}}
		releaseLookup := make(chan struct{})
		var lookupCount atomic.Int32
		resolve := func() (*adapter.ConnectionOwner, error) {
			lookupCount.Add(1)
			<-releaseLookup
			return info, nil
		}

		results := make(chan *adapter.ConnectionOwner, callers)
		resolved := make(chan bool, callers)
		for range callers {
			go func() {
				result, err, performed := cache.loadOrResolve(key, resolve)
				if err != nil {
					t.Errorf("loadOrResolve: %v", err)
				}
				results <- result
				resolved <- performed
			}()
		}
		synctest.Wait()
		if count := lookupCount.Load(); count != 1 {
			t.Fatalf("concurrent lookups started %d resolvers", count)
		}
		close(releaseLookup)

		performedCount := 0
		for range callers {
			if result := <-results; result != info {
				t.Fatalf("resolved process info = %v, want shared result", result)
			}
			if <-resolved {
				performedCount++
			}
		}
		if count := lookupCount.Load(); count != 1 {
			t.Fatalf("process resolver called %d times, want 1", count)
		}
		if performedCount != 1 {
			t.Fatalf("performed result reported %d times, want 1", performedCount)
		}
	})
}

// A negative lookup can expire before older positive entries. Replacing
// that lookup must not cause its successor to be evicted at the old deadline.
func TestProcessInfoCacheExpiryOrder(t *testing.T) {
	c := newProcessInfoCache()
	start := time.Unix(100, 0)
	positive := processInfoCacheKey{processID: 1}
	negative := processInfoCacheKey{processID: 2}
	replaced := processInfoCacheKey{processID: 3}
	info := &adapter.ConnectionOwner{}
	c.storeLocked(positive, info, nil, start)
	c.storeLocked(replaced, info, errors.New("unavailable"), start)
	c.storeLocked(negative, info, errors.New("unavailable"), start.Add(time.Millisecond))
	c.storeLocked(replaced, info, nil, start.Add(2*time.Millisecond))
	c.storeLocked(processInfoCacheKey{processID: 4}, info, nil, start.Add(processInfoNegativeCacheLifetime))
	if len(c.entries) != 4 {
		t.Fatal("entry removed at superseded deadline")
	}
	c.storeLocked(processInfoCacheKey{processID: 5}, info, nil, start.Add(processInfoNegativeCacheLifetime+time.Millisecond))
	if _, ok := c.entries[negative]; ok || len(c.entries) != 4 {
		t.Fatal("negative cache deadline missed")
	}
	c.storeLocked(processInfoCacheKey{processID: 6}, info, nil, start.Add(processInfoCacheLifetime))
	if _, ok := c.entries[positive]; ok {
		t.Fatal("positive cache deadline missed")
	}
	if got, err, ok := c.loadLocked(replaced, start.Add(processInfoCacheLifetime)); !ok || err != nil || got != info {
		t.Fatal("replacement expired early")
	}
}

// A reused PID with a different UID is a miss immediately. For the same
// UID, the cache bounds reuse by its positive lifetime.
func TestProcessCachePIDReuse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cache := newProcessInfoCache()
		key := processInfoCacheKey{processID: 123, userID: 1000}
		cache.storeLocked(key, &adapter.ConnectionOwner{ProcessPaths: []string{"/old"}}, nil, time.Now())
		reused := key
		reused.userID++
		if _, _, hit := cache.loadLocked(reused, time.Now()); hit {
			t.Fatal("PID reuse crossed a UID boundary")
		}
		time.Sleep(processInfoCacheLifetime)
		replacement := &adapter.ConnectionOwner{ProcessPaths: []string{"/new"}}
		got, err, resolved := cache.loadOrResolve(key, func() (*adapter.ConnectionOwner, error) {
			return replacement, nil
		})
		if !resolved || err != nil || got != replacement {
			t.Fatalf("PID reuse after expiry: %+v, %v", got, err)
		}
	})
}
