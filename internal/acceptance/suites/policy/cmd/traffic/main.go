// Command traffic runs the policy journeys against a running deployment.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/rs/zerolog"

	policy "github.com/pomerium/pomerium/internal/acceptance/suites/policy"
)

func main() {
	log.SetFlags(0)
	zerolog.SetGlobalLevel(zerolog.WarnLevel)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	commands := map[string]func(context.Context, *flag.FlagSet, []string) error{"config": config, "person": person, "approve": approve, "compare": compare}
	// Every request of a journey must be accounted for.
	for name, journey := range map[string]func(context.Context, *flag.FlagSet, []string) error{
		"run": run, "load": load, "migrate": migrate, "outage": outage, "first": first, "edits": edits, "facts": facts, "names": names,
	} {
		commands[name] = func(ctx context.Context, fs *flag.FlagSet, args []string) error {
			ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
			defer cancel()
			policy.Follow(ctx)
			return errors.Join(journey(ctx, fs, args), policy.Close(ctx))
		}
	}
	if len(os.Args) < 2 || commands[os.Args[1]] == nil {
		log.Fatalf("usage: traffic %s [flags]", strings.Join(slices.Sorted(maps.Keys(commands)), "|"))
	}
	if err := commands[os.Args[1]](ctx, flag.NewFlagSet(os.Args[1], flag.ExitOnError), os.Args[2:]); err != nil {
		log.Fatal("FAIL: ", err)
	}
	fmt.Println("PASS")
}

// write saves a report, if the caller asked for one.
func write(file string, report any) error {
	if file == "" {
		return nil
	}
	raw, err := json.MarshalIndent(report, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(file, raw, 0o644)
}

func config(_ context.Context, fs *flag.FlagSet, args []string) error {
	var s policy.Scenario
	fs.Func("scenario", "scenario file", s.Load)
	language := fs.String("language", "ppl", "ppl or cel")
	_ = fs.Parse(args)
	return s.WriteConfig("config", *language)
}

func person(ctx context.Context, fs *flag.FlagSet, args []string) error {
	name := fs.String("name", "", "user name")
	_ = fs.Parse(args)
	k := new(policy.Keycloak)
	if err := k.Prepare(ctx, 15*time.Second); err != nil {
		return err
	}
	_, err := k.Create(ctx, *name, []string{"engineering", "contractors"})
	return err
}

func approve(ctx context.Context, fs *flag.FlagSet, args []string) error {
	name := fs.String("name", "", "user name")
	no := fs.Bool("withdraw", false, "withdraw the approval")
	_ = fs.Parse(args)
	return policy.Approve(ctx, *name, !*no)
}

func names(ctx context.Context, fs *flag.FlagSet, args []string) error {
	var s policy.Scenario
	fs.Func("scenario", "scenario file", s.Load)
	_ = fs.Parse(args)
	return policy.GroupNames(ctx, s)
}

func run(ctx context.Context, fs *flag.FlagSet, args []string) error {
	var o policy.Options
	fs.Func("scenario", "scenario file", o.Scenario.Load)
	fs.IntVar(&o.Copies, "people", 1, "how many people make the change")
	fs.DurationVar(&o.Interval, "interval", 25*time.Millisecond, "time between requests on one stream")
	fs.DurationVar(&o.Cycle, "cycle", 10*time.Second, "session refresh interval")
	fs.DurationVar(&o.Deadline, "deadline", 12*time.Second, "when access must have ended")
	fs.DurationVar(&o.Tail, "tail", 5*time.Second, "how long to keep asking after the deadline")
	fs.StringVar(&o.BrowserUser, "browser-user", "", "a person who signed in with a browser")
	fs.StringVar(&o.BrowserState, "browser-state", "", "that browser's saved cookies")
	fs.DurationVar(&o.Directory, "directory", 0, "copy Keycloak groups into directory records this often")
	fs.BoolVar(&o.Restart, "restart", false, "restart replica B once access has ended")
	out := fs.String("out", "", "file for the full report")
	_ = fs.Parse(args)
	r, err := policy.Run(ctx, o)
	if err != nil {
		return err
	}
	// Seconds from Keycloak's answer to the change, by change and event.
	series := map[string][]float64{}
	for _, t := range r.Trials {
		add := func(event string, d time.Duration) {
			key := t.Change + ": " + event
			series[key] = append(series[key], d.Seconds())
		}
		add("databroker published", t.Published)
		for replica, at := range t.LastGrant {
			add("last grant on "+replica, at)
			add("last grant on "+replica+" after publication", at-t.Published)
		}
	}
	if len(series) > 0 {
		fmt.Printf("  %-52s %6s %8s %8s %8s %8s\n", "seconds", "people", "p50", "p90", "p99", "max")
	}
	for _, name := range slices.Sorted(maps.Keys(series)) {
		q := policy.NewQuantiles(series[name])
		fmt.Printf("  %-52s %6d %8.3f %8.3f %8.3f %8.3f\n", name, len(series[name]), q.P50, q.P90, q.P99, q.Max)
	}
	if o.Restart {
		fmt.Printf("  restart of B: %d unanswered, then %d answered\n", r.Unanswered, r.Answered)
	}
	return write(*out, r)
}

func workloadFlags(fs *flag.FlagSet, w *policy.Workload) {
	fs.IntVar(&w.People, "users", 100, "people")
	fs.IntVar(&w.Routes, "routes", 100, "applications")
	fs.IntVar(&w.Rules, "rules", 100, "different rules")
}

// load runs inside the deployment's network, started by compare.
func load(ctx context.Context, fs *flag.FlagSet, args []string) error {
	var w policy.Workload
	workloadFlags(fs, &w)
	rate := fs.Int("rate", 0, "requests per second")
	warm := fs.Duration("warm", 0, "time before measuring")
	measured := fs.Duration("for", 0, "time to measure")
	seed := fs.Uint64("seed", 1, "decides who asks for what")
	_ = fs.Parse(args)
	raw, err := os.ReadFile(filepath.Join(policy.GenDir, "people.json"))
	if err != nil {
		return err
	}
	var people []policy.SignedIn
	if err := json.Unmarshal(raw, &people); err != nil {
		return err
	}
	r, err := policy.Load(ctx, w, people, *rate, *warm, *measured, *seed)
	if err != nil {
		return err
	}
	return write(filepath.Join(policy.GenDir, "load.json"), r)
}

func migrate(ctx context.Context, fs *flag.FlagSet, args []string) error {
	next := fs.String("next", "", "image to upgrade to")
	cel := fs.Bool("cel", false, "also save policies in CEL, once upgraded")
	out := fs.String("out", "", "file for the steps")
	_ = fs.Parse(args)
	steps, err := policy.Migrate(ctx, os.Getenv("POMERIUM_IMAGE"), *next, *cel)
	return errors.Join(err, write(*out, steps))
}

func outage(ctx context.Context, fs *flag.FlagSet, args []string) error {
	var o policy.Options
	fs.Func("scenario", "scenario file", o.Scenario.Load)
	fs.DurationVar(&o.Interval, "interval", 50*time.Millisecond, "time between requests on one stream")
	service := fs.String("service", "databroker", "service to take away")
	freeze := fs.Bool("freeze", false, "freeze the service instead of stopping it")
	out := fs.String("out", "", "file for the phases")
	_ = fs.Parse(args)
	phases, err := policy.Outage(ctx, o, *service, *freeze)
	for _, p := range phases {
		fmt.Printf("%s, last wrong answer after %v\n", p.Name, p.Recovery)
		for _, who := range slices.Sorted(maps.Keys(p.Answers)) {
			_, want, _ := strings.Cut(who, ": ")
			if answers := p.Answers[who]; len(answers) > 1 || answers[want] == 0 {
				fmt.Printf("  %-46s %v\n", who, answers)
			}
		}
	}
	return errors.Join(err, write(*out, phases))
}

func first(ctx context.Context, fs *flag.FlagSet, args []string) error {
	n := fs.Int("people", 100, "how many people sign in")
	_ = fs.Parse(args)
	answers, waited, err := policy.FirstRequests(ctx, *n)
	fmt.Printf("first answer from the other replica: %v, access after p50 %.0f ms, max %.0f ms\n", answers, waited.P50, waited.Max)
	return err
}

func edits(ctx context.Context, fs *flag.FlagSet, args []string) error {
	stored := fs.Int("routes", 200, "stored routes, each with its own policy")
	n := fs.Int("edits", 500, "how many edits, an even number")
	cel := fs.Bool("cel", false, "write the rules in CEL")
	out := fs.String("out", "", "file for the report")
	_ = fs.Parse(args)
	r, err := policy.Edits(ctx, *stored, *n, *cel)
	if err != nil {
		return err
	}
	for _, replica := range slices.Sorted(maps.Keys(r.Took)) {
		q := r.Took[replica]
		fmt.Printf("  replica %s: ms from saved to enforced: p50 %.0f p95 %.0f max %.0f\n", replica, q.P50, q.P95, q.Max)
	}
	fmt.Printf("  replica A restarted: ms to the right answer: p50 %.0f max %.0f\n", r.Restarts.P50, r.Restarts.Max)
	for _, memory := range r.Memory {
		fmt.Printf("  MB: %v\n", memory)
	}
	return write(*out, r)
}

func compare(ctx context.Context, fs *flag.FlagSet, args []string) error {
	o := policy.CompareOptions{A: policy.Side{Name: "base"}, B: policy.Side{Name: "new"}}
	workloadFlags(fs, &o.Workload)
	fs.StringVar(&o.Kind, "kind", "noise", "noise, engine or language: which budgets apply")
	fs.StringVar(&o.A.Image, "base", "", "image to compare with")
	fs.StringVar(&o.A.Rules, "base-rules", "ppl", "ppl or cel")
	fs.StringVar(&o.B.Image, "new", "", "image to judge")
	fs.StringVar(&o.B.Rules, "new-rules", "ppl", "ppl or cel")
	fs.IntVar(&o.Rate, "rate", 200, "requests per second")
	fs.IntVar(&o.Pairs, "pairs", 10, "pairs of runs")
	fs.DurationVar(&o.Warm, "warm", 15*time.Second, "time before measuring")
	fs.DurationVar(&o.Measured, "for", time.Minute, "time to measure")
	fs.Uint64Var(&o.Seed, "seed", 1, "decides the requests and the order")
	fs.Func("busy", "command that succeeds while something else uses the machine", func(s string) error {
		o.Busy = strings.Fields(s)
		return nil
	})
	out := fs.String("out", "", "file for every number")
	_ = fs.Parse(args)
	c, err := policy.Compare(ctx, o, func(c *policy.Comparison) error { return write(*out, c) })
	if err != nil {
		return err
	}
	fmt.Printf("%s: %d people, %d routes, %d rules, %d/s, %d pairs, %d disturbed and repeated\n", o.Kind, o.People, o.Routes, o.Rules, o.Rate, len(c.Pairs), c.Disturbed)
	fmt.Printf("  %-17s %9s %9s %7s   %-15s %s\n", "", "base", "new", "ratio", "95% interval", "budget")
	for _, r := range c.Ratios {
		budget := ""
		if r.Budget > 0 {
			budget = fmt.Sprintf("%.2f %s", r.Budget, r.Verdict)
		}
		fmt.Printf("  %-17s %9.2f %9.2f %7.3f   %.3f to %.3f  %s\n", r.Metric, r.Base, r.New, r.Ratio, r.Low, r.High, budget)
	}
	return nil
}

func facts(ctx context.Context, fs *flag.FlagSet, args []string) error {
	_ = fs.Parse(args)
	steps, err := policy.OutsideFacts(ctx)
	for _, step := range steps {
		fmt.Printf("%-58s %4d ms\n", step.Name, step.Took.Milliseconds())
	}
	return err
}
