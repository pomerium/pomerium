package raft

import (
	"cmp"
	"sync"

	"github.com/hashicorp/raft"
	"github.com/tidwall/btree/v2"
)

// NewLogStore creates a new raft log store.
//
// Logs are stored in a btree ordered by index.
func NewLogStore() raft.LogStore {
	return &logStore{
		logs: btree.NewTableOptions(btree.TableOptions[*raft.Log]{
			Compare: func(log1, log2 *raft.Log) int {
				return cmp.Compare(log1.Index, log2.Index)
			},
		}),
	}
}

type logStore struct {
	mu   sync.RWMutex
	logs *btree.Table[*raft.Log]
}

func (s *logStore) FirstIndex() (uint64, error) {
	s.mu.RLock()
	log, ok := s.logs.Front()
	s.mu.RUnlock()
	if !ok {
		return 0, nil
	}
	return log.Index, nil
}

func (s *logStore) LastIndex() (uint64, error) {
	s.mu.RLock()
	log, ok := s.logs.Back()
	s.mu.RUnlock()
	if !ok {
		return 0, nil
	}
	return log.Index, nil
}

func (s *logStore) GetLog(index uint64, log *raft.Log) error {
	s.mu.RLock()
	l, ok := s.logs.Lookup(&raft.Log{Index: index})
	s.mu.RUnlock()
	if !ok {
		return raft.ErrLogNotFound
	}
	*log = *l
	return nil
}

func (s *logStore) StoreLog(log *raft.Log) error {
	s.mu.Lock()
	s.logs.Set(log)
	s.mu.Unlock()
	return nil
}

func (s *logStore) StoreLogs(logs []*raft.Log) error {
	s.mu.Lock()
	for _, log := range logs {
		s.logs.Set(log)
	}
	s.mu.Unlock()
	return nil
}

func (s *logStore) DeleteRange(minIndex, maxIndex uint64) error {
	s.mu.Lock()
	s.logs.DrainOptions(&raft.Log{Index: minIndex}, &raft.Log{Index: maxIndex},
		btree.DrainOptions{
			MaxInclusive: true,
			NoReturn:     true,
		})
	s.mu.Unlock()
	return nil
}
