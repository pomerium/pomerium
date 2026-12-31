// Package scheduler contains a priority queue based on time.
package scheduler

import (
	"cmp"
	"time"

	"github.com/tidwall/btree/v2"
)

var maxTime = time.Unix(1<<63-62135596801, 999999999)

type item struct {
	key  string
	time time.Time
}

// A Scheduler implements a priority queue based on time. The scheduler is not thread-safe for multiple writers.
type Scheduler struct {
	byTime *btree.Table[item]
	byKey  *btree.Table[item]
}

// New creates a new Scheduler.
func New() *Scheduler {
	return &Scheduler{
		byTime: btree.NewTableOptions(btree.TableOptions[item]{
			Compare: func(i1, i2 item) int {
				return cmp.Or(
					i1.time.Compare(i2.time),
					cmp.Compare(i1.key, i2.key),
				)
			},
		}),
		byKey: btree.NewTableOptions(btree.TableOptions[item]{
			Compare: func(i1, i2 item) int {
				return cmp.Compare(i1.key, i2.key)
			},
		}),
	}
}

// Add adds an item to the scheduler.
func (s *Scheduler) Add(due time.Time, key string) {
	item := item{key: key, time: due}
	if current, ok := s.byKey.Lookup(item); ok {
		s.byKey.Delete(current)
		s.byTime.Delete(current)
	}
	s.byKey.Set(item)
	s.byTime.Set(item)
}

// Remove removes an item from the scheduler and de-schedules it.
func (s *Scheduler) Remove(key string) {
	item, ok := s.byKey.Lookup(item{key: key})
	if ok {
		s.byKey.Delete(item)
		s.byTime.Delete(item)
	}
}

// Next retrieves the next time an item is due.
func (s *Scheduler) Next() (time.Time, string) {
	item, ok := s.byTime.Front()
	if !ok {
		return maxTime, ""
	}
	return item.time, item.key
}
