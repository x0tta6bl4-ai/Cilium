/*
Unit tests for the Cilium Identity Cache Race Condition Fix
GitHub Issue: https://github.com/alulaalmi/Cilium/issues/1

Tests verify:
1. Race condition during rapid Pod recreation
2. Stale event rejection
3. Synchronous cache invalidation
4. Endpoint identity verification

Author: x0tta6bl4
License: Apache-2.0
*/

package ipcache

import (
	"sync"
	"testing"
	"time"

	"github.com/cilium/cilium/pkg/identity"
)

// MockBPFMap implements BPFMapInterface for testing
type MockBPFMap struct {
	deleted map[string]bool
	updated map[string][]byte
}

func NewMockBPFMap() *MockBPFMap {
	return &MockBPFMap{
		deleted: make(map[string]bool),
		updated: make(map[string][]byte),
	}
}

func (m *MockBPFMap) Delete(key []byte) error {
	m.deleted[string(key)] = true
	return nil
}

func (m *MockBPFMap) Update(key, value []byte) error {
	m.updated[string(key)] = value
	return nil
}

// TestRaceConditionRapidPodRecreation tests the core race condition fix
func TestRaceConditionRapidPodRecreation(t *testing.T) {
	bpfMap := NewMockBPFMap()
	cache := NewEnhancedIPCache(bpfMap)

	var wg sync.WaitGroup

	// Pod 1: Create with identity 100 (RV=1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		cache.UpsertIP("10.0.0.1", 100, 1)
	}()

	// Pod 2: Create with identity 200 (same IP, higher RV)
	wg.Add(1)
	go func() {
		defer wg.Done()
		cache.UpsertIP("10.0.0.1", 200, 2)
	}()

	// Pod 1: Delete (delayed - simulates out-of-order)
	wg.Add(1)
	go func() {
		defer wg.Done()
		time.Sleep(50 * time.Millisecond)
		cache.DeleteIP("10.0.0.1")
	}()

	wg.Wait()
	time.Sleep(100 * time.Millisecond)

	// Verify: Pod 2's identity (200) should be preserved
	identity, exists := cache.GetIdentity("10.0.0.1")
	if !exists {
		t.Error("IP 10.0.0.1 should exist in cache")
	}
	if identity != 200 {
		t.Errorf("Expected identity 200, got %d", identity)
	}

	// Verify: BPF map should be invalidated for Pod 1
	if !bpfMap.deleted["10.0.0.1"] {
		t.Error("BPF map should have been invalidated for IP 10.0.0.1")
	}
}

// TestStaleEventRejection tests that older events are rejected
func TestStaleEventRejection(t *testing.T) {
	bpfMap := NewMockBPFMap()
	cache := NewEnhancedIPCache(bpfMap)

	// Insert with high version
	cache.UpsertIP("10.0.0.1", 200, 2)

	// Try to insert with lower version (stale)
	cache.UpsertIP("10.0.0.1", 100, 1)

	// Should keep version 200
	identity, _ := cache.GetIdentity("10.0.0.1")
	if identity != 200 {
		t.Errorf("Expected identity 200, got %d", identity)
	}
}

// TestPendingDeletionBlocksNewInserts tests that pending deletion blocks new inserts
func TestPendingDeletionBlocksNewInserts(t *testing.T) {
	bpfMap := NewMockBPFMap()
	cache := NewEnhancedIPCache(bpfMap)

	// Insert initial entry
	cache.UpsertIP("10.0.0.1", 100, 1)

	// Mark as pending deletion
	cache.DeleteIP("10.0.0.1")

	// Try to insert with higher version - should be rejected
	cache.UpsertIP("10.0.0.1", 200, 2)

	// Identity should still be 100 (pending deletion blocks new inserts)
	identity, exists := cache.GetIdentity("10.0.0.1")
	if exists {
		t.Error("IP 10.0.0.1 should not be found after pending deletion")
	}
}

// TestVerifyEndpointIdentity tests the endpoint identity verification
func TestVerifyEndpointIdentity(t *testing.T) {
	bpfMap := NewMockBPFMap()
	cache := NewEnhancedIPCache(bpfMap)

	// Insert entry
	cache.UpsertIP("10.0.0.1", 100, 1)

	// Verify correct identity
	if !cache.VerifyEndpointIdentity("10.0.0.1", 100) {
		t.Error("Should return true for matching identity")
	}

	// Verify stale identity
	if cache.VerifyEndpointIdentity("10.0.0.1", 200) {
		t.Error("Should return false for mismatched identity")
	}

	// Verify pending deletion
	cache.DeleteIP("10.0.0.1")
	if cache.VerifyEndpointIdentity("10.0.0.1", 100) {
		t.Error("Should return false for pending deletion")
	}
}

// TestConcurrentAccess tests thread safety
func TestConcurrentAccess(t *testing.T) {
	bpfMap := NewMockBPFMap()
	cache := NewEnhancedIPCache(bpfMap)

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ip := "10.0.0." + string(rune('0'+i%10))
			cache.UpsertIP(ip, identity.NumericIdentity(i), uint64(i))
		}(i)
	}
	wg.Wait()

	// Should not panic or deadlock
	t.Log("Concurrent access test passed")
}
