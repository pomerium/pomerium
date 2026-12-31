// Package policy contains the Pomerium Policy Language.
package policy

// DenyScript is sent beside every policy. A proxy from before the policy engine
// only runs Rego, and would ignore a policy without a script, even one that
// denies. With this one it refuses the route.
const DenyScript = "package pomerium.policy\ndeny := true\n"
