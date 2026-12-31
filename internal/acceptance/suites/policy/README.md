# Access policy suite

Who gets in, who does not, and how soon a change takes effect. The suite treats Pomerium as a black box: give it an image, and it signs people in through Keycloak, sends their requests through two proxies, and compares every answer with the scenario. It never asks how Pomerium reached a decision, so the same suite judges today's release and whatever replaces its policy engine. Rules are written in PPL and in CEL. PPL is the default, and nothing needs a Pomerium that has CEL unless `RULES` asks for it.

`make image` builds the image from the current source. `make judge` plays every journey against it, or against another image set with `POMERIUM_IMAGE`. `make help` lists the rest.

## What makes an answer count

- **A grant** counts only if the application names itself and the request, and says who asked, from an assertion it verified with Pomerium's public keys.
- **A refusal** counts only if Pomerium wrote it and the application never saw the request.
- **Every request is accounted for.** The application records what it receives, and the ledger pairs each record with an answer. One missing record fails the run.
- **Expected answers come from the scenario.** They are never copied from a build.

## Timing

Requests leave on a fixed schedule and do not wait for earlier answers, so a slow server cannot hide its own delay. Times start when the change was accepted: by Keycloak for a group, by the databroker for a policy.

The realm's tokens last 15 seconds, so Pomerium refreshes a session every 10 seconds. A removed group must be enforced within 12: one refresh and 2 seconds to spread.

## Comparing two builds

`traffic compare` runs two images in pairs, in random order, with the same requests from the same signed-in people. Each person uses five applications, and every connection is open before timing starts, so the numbers describe established sessions and not handshakes. The client runs inside the Docker network, because port forwarding on a laptop runs out of connections and adds delay.

A target passes only if its whole 95% interval passes. Otherwise it is a miss or inconclusive. The budgets are in `compare.go`, and they are set before a candidate is measured. A pair that something else disturbed is thrown away and repeated without looking at its numbers, and the report says how many. Compare a build with itself first: that is the noise.

## Limits

- Authorize keeps a record of an outside data source for a minute, also when it found none. `traffic facts` therefore allows 65 seconds for a change, where a group or a sign-out has 12 and 2.
- Directory records are read from Keycloak with the provider Pomerium uses, but this suite writes them. It does not test the Enterprise Console's own sync.
- Each replica is a proxy with its own authorize service. Both share one databroker on PostgreSQL. There is no load balancer, so a restarting replica drops requests. A proxy that has just started answers 404 until it has loaded its stored routes.
- Slots run several deployments on one machine. Use one at a time for latency or capacity.
