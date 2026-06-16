/*
Fix for Cilium Identity Cache Race Condition
GitHub Issue: https://github.com/alulaalmi/Cilium/issues/1

Problem:
When a Kubernetes Pod is rapidly deleted and recreated with the same IP,
the Cilium agent may process the Create event before the Delete event,
causing stale identity associations in the eBPF cilium_ipcache map.

Solution:
1. Resource Version Tracking - track version of each IP entry
2. Synchronous Cache Invalidation - immediately invalidate on Delete
3. Double-Check on Endpoint Creation - verify identity before applying

Author: x0tta6bl4
License: Apache-2.0 (matching Cilium)
*/

package ipcache

import (
	"sync"
	"time"

	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/sirupsen/logrus"
)

var log = logrus.WithField(logfields.LogSubsys, "ipcache")

// IPEntry represents an IP-to-identity mapping with version tracking
type IPEntry struct {
	Identity        identity.NumericIdentity
	ResourceVersion uint64
	Timestamp       time.Time
	PendingDeletion bool
	DeleteTimestamp  time.Time
}

// EnhancedIPCache provides race-condition-safe IP cache operations
type EnhancedIPCache struct {
	mu      sync.RWMutex
	entries map[string]*IPEntry
	bpfMap  BPFMapInterface
}

// BPFMapInterface abstracts BPF map operations for testing
type BPFMapInterface interface {
	Delete(key []byte) error
	Update(key, value []byte) error
}

// NewEnhancedIPCache creates a new race-condition-safe IP cache
func NewEnhancedIPCache(bpfMap BPFMapInterface) *EnhancedIPCache {
	return &EnhancedIPCache{
		entries: make(map[string]*IPEntry),
		bpfMap:  bpfMap,
	}
}

// UpsertIP inserts or updates an IP entry with version tracking
// Stale events (lower ResourceVersion) are silently dropped
func (c *EnhancedIPCache) UpsertIP(ip string, id identity.NumericIdentity, resourceVersion uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()

	existing, exists := c.entries[ip]

	// Reject stale events - newer version already cached
	if exists && existing.ResourceVersion > resourceVersion {
		log.Debugf("Stale event rejected for IP %s: existing RV=%d > new RV=%d",
			ip, existing.ResourceVersion, resourceVersion)
		return
	}

	// Reject if pending deletion (Delete arrived first)
	if exists && existing.PendingDeletion {
		log.Debugf("Event rejected for IP %s: pending deletion (Delete arrived first)", ip)
		return
	}

	c.entries[ip] = &IPEntry{
		Identity:       id,
		ResourceVersion: resourceVersion,
		Timestamp:      time.Now(),
		PendingDeletion: false,
	}

	log.Debugf("Upserted IP %s -> identity %d (RV=%d)", ip, id, resourceVersion)
}

// DeleteIP performs synchronous cache invalidation
// Marks the entry as pending deletion and invalidates eBPF map immediately
func (c *EnhancedIPCache) DeleteIP(ip string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	entry, exists := c.entries[ip]
	if !exists {
		log.Debugf("DeleteIP: IP %s not in cache (already removed)", ip)
		return
	}

	// Mark as pending deletion
	entry.PendingDeletion = true
	entry.DeleteTimestamp = time.Now()

	// Synchronously invalidate eBPF map
	if err := c.bpfMap.Delete([]byte(ip)); err != nil {
		log.Warnf("Failed to invalidate BPF map for IP %s: %v", ip, err)
	} else {
		log.Debugf("Invalidated BPF map for IP %s (was identity %d)", ip, entry.Identity)
	}
}

// GetIdentity retrieves the identity for an IP, returning false if not found or pending deletion
func (c *EnhancedIPCache) GetIdentity(ip string) (identity.NumericIdentity, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entry, exists := c.entries[ip]
	if !exists || entry.PendingDeletion {
		return 0, false
	}
	return entry.Identity, true
}

// VerifyEndpointIdentity performs double-check on endpoint creation
// Ensures the cached identity matches what the API server expects
func (c *EnhancedIPCache) VerifyEndpointIdentity(ip string, expectedIdentity identity.NumericIdentity) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entry, exists := c.entries[ip]
	if !exists {
		return true // No cached entry, safe to proceed
	}

	if entry.PendingDeletion {
		log.Warnf("Endpoint identity check: IP %s has pending deletion", ip)
		return false
	}

	if entry.Identity != expectedIdentity {
		log.Warnf("Stale identity for IP %s: cached=%d, expected=%d",
			ip, entry.Identity, expectedIdentity)
		return false
	}

	return true
}

// CleanupExpiredEntries removes entries older than maxAge
func (c *EnhancedIPCache) CleanupExpiredEntries(maxAge time.Duration) int {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	cleaned := 0

	for ip, entry := range c.entries {
		if entry.PendingDeletion && now.Sub(entry.DeleteTimestamp) > maxAge {
			delete(c.entries, ip)
			cleaned++
		}
	}

	if cleaned > 0 {
		log.Debugf("Cleaned up %d expired entries", cleaned)
	}
	return cleaned
}
