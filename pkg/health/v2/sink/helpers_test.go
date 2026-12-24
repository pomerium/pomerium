package sink

import (
	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
)

func condOK(details ...string) healthv2.Condition {
	if len(details)%2 != 0 {
		panic("requires k1,v1,k2,v2 format")
	}
	if len(details) == 0 {
		return healthv2.Condition{OK: true}
	}
	m := make(map[string]string, len(details)/2)
	for i := 0; i < len(details); i += 2 {
		m[details[i]] = details[i+1]
	}
	return healthv2.Condition{OK: true, Info: healthv2.Info{Details: m}}
}

func condFail(reason string) healthv2.Condition {
	return healthv2.Condition{Info: healthv2.Info{Reason: reason}}
}

func snapshotOf(checkers ...healthv2.EvalStatus) healthv2.Snapshot {
	return healthv2.Snapshot{Results: checkers}
}

func healthy(service healthv2.ServiceID, component string) healthv2.EvalStatus {
	return healthv2.EvalStatus{
		Service:     service,
		Component:   component,
		Initialized: condOK(),
		Ready:       condOK(),
		Healthy:     condOK(),
	}
}

func starting(service healthv2.ServiceID, component string) healthv2.EvalStatus {
	return healthv2.EvalStatus{
		Service:     service,
		Component:   component,
		Initialized: condFail("loading"),
		Ready:       condFail("loading"),
		Healthy:     condOK(),
	}
}

func notReady(service healthv2.ServiceID, component string) healthv2.EvalStatus {
	return healthv2.EvalStatus{
		Service:     service,
		Component:   component,
		Initialized: condOK(),
		Ready:       condFail("syncing"),
		Healthy:     condOK(),
	}
}

func unhealthy(service healthv2.ServiceID, component string) healthv2.EvalStatus {
	return healthv2.EvalStatus{
		Service:     service,
		Component:   component,
		Initialized: condOK(),
		Ready:       condOK(),
		Healthy:     condFail("foo"),
	}
}
