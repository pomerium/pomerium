package orderedkv

import (
	"cmp"
	"net/netip"
	"slices"
	"time"

	"github.com/gaissmai/bart"
	"github.com/tidwall/btree/v2"

	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	registrypb "github.com/pomerium/pomerium/pkg/grpc/registry"
)

type optionsNode struct {
	recordType string
	options    *databrokerpb.Options
}

type recordCIDRNode struct {
	recordType string
	recordID   string
	prefix     netip.Prefix
}

type recordCIDRIndex struct {
	table bart.Table[[]recordCIDRNode]
}

func newRecordCIDRIndex() *recordCIDRIndex {
	return &recordCIDRIndex{}
}

func (idx *recordCIDRIndex) add(node recordCIDRNode) {
	idx.table.Modify(node.prefix, func(nodes []recordCIDRNode, _ bool) ([]recordCIDRNode, bool) {
		nodes = slices.DeleteFunc(nodes, func(n recordCIDRNode) bool {
			return n == node
		})
		return append(nodes, node), false
	})
}

func (idx *recordCIDRIndex) delete(node recordCIDRNode) {
	idx.table.Modify(node.prefix, func(nodes []recordCIDRNode, _ bool) (_ []recordCIDRNode, del bool) {
		nodes = slices.DeleteFunc(nodes, func(n recordCIDRNode) bool {
			return n == node
		})
		return nodes, len(nodes) == 0
	})
}

func (idx *recordCIDRIndex) lookupAddr(recordType string, addr netip.Addr) []recordCIDRNode {
	nodes, ok := idx.table.Lookup(addr)
	if !ok {
		return nil
	}
	nodes = slices.Clone(nodes)

	if recordType == "" {
		return nodes
	}

	return slices.DeleteFunc(nodes, func(node recordCIDRNode) bool {
		return node.recordType != recordType
	})
}

func (idx *recordCIDRIndex) lookupPrefix(recordType string, prefix netip.Prefix) []recordCIDRNode {
	nodes, ok := idx.table.LookupPrefix(prefix)
	if !ok {
		return nil
	}
	nodes = slices.Clone(nodes)

	if recordType == "" {
		return nodes
	}

	return slices.DeleteFunc(nodes, func(node recordCIDRNode) bool {
		return node.recordType != recordType
	})
}

type registryServiceNode struct {
	kind      registrypb.ServiceKind
	endpoint  string
	expiresAt time.Time
}

type registryServiceIndex struct {
	byExpiresAt    *btree.Table[registryServiceNode]
	byKindEndpoint *btree.Table[registryServiceNode]
}

func newRegistryServiceIndex() *registryServiceIndex {
	return &registryServiceIndex{
		byExpiresAt: btree.NewTableOptions(btree.TableOptions[registryServiceNode]{Compare: func(a, b registryServiceNode) int {
			return cmp.Or(
				a.expiresAt.Compare(b.expiresAt),
				cmp.Compare(a.kind, b.kind),
				cmp.Compare(a.endpoint, b.endpoint),
			)
		}}),
		byKindEndpoint: btree.NewTableOptions(btree.TableOptions[registryServiceNode]{Compare: func(a, b registryServiceNode) int {
			return cmp.Or(
				cmp.Compare(a.kind, b.kind),
				cmp.Compare(a.endpoint, b.endpoint),
			)
		}}),
	}
}

func (idx *registryServiceIndex) add(svc *registrypb.Service, now time.Time, ttl time.Duration) {
	node := registryServiceNode{
		kind:      svc.GetKind(),
		endpoint:  svc.GetEndpoint(),
		expiresAt: now.Add(ttl),
	}
	if previous, ok := idx.byKindEndpoint.Lookup(node); ok {
		idx.byExpiresAt.Delete(previous)
	}
	idx.byKindEndpoint.Set(node)
	idx.byExpiresAt.Set(node)

	// remove any expired services
	idx.cleanup(now)
}

func (idx *registryServiceIndex) list(now time.Time) []*registrypb.Service {
	// remove any expired services
	idx.cleanup(now)

	var svcs []*registrypb.Service
	for item := range idx.byKindEndpoint.All() {
		svcs = append(svcs, &registrypb.Service{Kind: item.kind, Endpoint: item.endpoint})
	}
	return svcs
}

func (idx *registryServiceIndex) cleanup(now time.Time) {
	var remove []registryServiceNode
	for item := range idx.byExpiresAt.Descend(registryServiceNode{
		expiresAt: now.Add(time.Nanosecond),
	}) {
		remove = append(remove, item)
	}
	for _, item := range remove {
		idx.byExpiresAt.Delete(item)
		idx.byKindEndpoint.Delete(item)
	}
}
