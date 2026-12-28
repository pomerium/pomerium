package healthv2

import (
	"maps"
	"slices"
	"strings"
)

type State int

const (
	StateStarting State = iota
	StateNotReady
	StateOK
	StateUnhealthy
)

func (s State) String() string {
	switch s {
	case StateNotReady:
		return "NOT_READY"
	case StateOK:
		return "OK"
	case StateUnhealthy:
		return "UNHEALTHY"
	default:
		return "STARTING"
	}
}

type Condition struct {
	// generic form of Initialized/Ready/Healhy
	OK   bool
	Info Info
}

func (c Condition) Equal(other Condition) bool {
	return c.OK == other.OK &&
		c.Info.Reason == other.Info.Reason &&
		maps.Equal(c.Info.Details, other.Info.Details)
}

type EvalStatus struct {
	Service     ServiceID
	Component   string
	Initialized Condition
	Ready       Condition
	Healthy     Condition
}

func (c EvalStatus) Key() string {
	return string(c.Service) + "/" + c.Component
}

// State returns Unhealthy, Starting, NotReady or OK, in that precedence.
func (c EvalStatus) State() State {
	// ordered by precedence.
	switch {
	case !c.Initialized.OK:
		return StateStarting
	case !c.Healthy.OK:
		return StateUnhealthy
	case !c.Ready.OK:
		return StateNotReady
	default:
		return StateOK
	}
}

func (c EvalStatus) Equal(other EvalStatus) bool {
	return c.Service == other.Service &&
		c.Component == other.Component &&
		c.Initialized.Equal(other.Initialized) &&
		c.Ready.Equal(other.Ready) &&
		c.Healthy.Equal(other.Healthy)
}

// A Snapshot must not be modified. A Snapshot without evaluators is the state
// before the first poll and is not initialized, ready or healthy.
type Snapshot struct {
	Results []EvalStatus
}

func (s Snapshot) Equal(other Snapshot) bool {
	return slices.EqualFunc(s.Results, other.Results, EvalStatus.Equal)
}

func (s Snapshot) Initialized() bool {
	return s.all(func(c EvalStatus) Condition { return c.Initialized })
}

func (s Snapshot) InitializedAndReason() (bool, string) {
	return s.allAndReason(func(c EvalStatus) Condition { return c.Initialized })
}

func (s Snapshot) Ready() bool {
	return s.all(func(c EvalStatus) Condition { return c.Ready })
}

func (s Snapshot) ReadyAndReason() (bool, string) {
	return s.allAndReason(func(c EvalStatus) Condition { return c.Ready })
}

func (s Snapshot) Healthy() bool {
	return s.all(func(c EvalStatus) Condition { return c.Healthy })
}

func (s Snapshot) HealthyAndReason() (bool, string) {
	return s.allAndReason(func(c EvalStatus) Condition { return c.Healthy })
}

func (s Snapshot) all(cond func(EvalStatus) Condition) bool {
	return len(s.Results) > 0 && !slices.ContainsFunc(s.Results, func(c EvalStatus) bool { return !cond(c).OK })
}

func (s Snapshot) allAndReason(cond func(EvalStatus) Condition) (bool, string) {
	if len(s.Results) == 0 {
		return false, ""
	}
	var reasons []string
	for _, st := range s.Results {
		cnd := cond(st)
		if cnd.OK {
			continue
		}
		if cnd.Info.Reason != "" {
			reasons = append(reasons, st.Key()+": "+cnd.Info.Reason)
		} else {
			reasons = append(reasons, st.Key())
		}
	}
	return len(reasons) == 0, strings.Join(reasons, "; ")
}

func (s Snapshot) Keys() []string {
	var keys []string
	for _, c := range s.Results {
		keys = append(keys, c.Key())
	}
	slices.Sort(keys)
	return keys
}
