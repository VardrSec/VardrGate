package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/VardrSec/vardrgate/internal/client"
	"github.com/VardrSec/vardrgate/internal/demo"
	"github.com/VardrSec/vardrgate/internal/engine"
	"github.com/VardrSec/vardrgate/internal/job"
	"github.com/VardrSec/vardrgate/internal/model"
	"github.com/VardrSec/vardrgate/internal/policy"
	"github.com/VardrSec/vardrgate/internal/report"
	"github.com/VardrSec/vardrgate/internal/requestguard"
	"github.com/VardrSec/vardrgate/internal/responsebudget"
	"github.com/VardrSec/vardrgate/internal/secretref"
	"github.com/VardrSec/vardrgate/internal/suite"
)

// Stdout formats. JSON is the default everywhere because VardrRunner and
// VardrMap consume it; the others are for people and CI logs (ADR 0014).
const (
	formatJSON     = "json"
	formatText     = "text"
	formatMarkdown = "markdown"
)

// outputs are the result destinations shared by every command that executes a
// test case.
type outputs struct {
	atomic bool // guarded managed output is published only after a complete write
	out    *string
	sarif  *string
	format *string
}

func addOutputFlags(fs *flag.FlagSet) outputs {
	return outputs{
		out:    fs.String("out", "", "path to write the result JSON (default: stdout, when --format is json)"),
		sarif:  fs.String("sarif", "", "path to write a SARIF 2.1.0 report for code scanning"),
		format: fs.String("format", formatJSON, "stdout format: json, text, or markdown (--out always writes JSON)"),
	}
}

func (o outputs) validate() error {
	switch *o.format {
	case formatJSON, formatText, formatMarkdown:
		return nil
	default:
		return fmt.Errorf("invalid --format %q (want json, text, or markdown)", *o.format)
	}
}

// emit writes every requested output. It runs before gate so that the result
// file, SARIF and summary exist even when the command exits 2 or 3, which is
// exactly when a CI job needs them.
//
// With the default JSON format and no --out, the result goes to stdout as it
// always has; with --out, stdout stays empty. Both are the contract VardrRunner
// relies on.
func (o outputs) emit(payload any, cases []report.Case) error {
	if *o.out != "" {
		write := writeJSON
		if o.atomic {
			write = writeJSONAtomic
		}
		if err := write(*o.out, payload); err != nil {
			return err
		}
	}
	if *o.sarif != "" {
		if err := writeSARIF(*o.sarif, cases); err != nil {
			return err
		}
	}
	switch *o.format {
	case formatText:
		return report.Text(os.Stdout, cases)
	case formatMarkdown:
		return report.Markdown(os.Stdout, cases)
	default:
		if *o.out == "" {
			return writeJSON("", payload)
		}
		return nil
	}
}

func writeSARIF(path string, cases []report.Case) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("write sarif: %w", err)
	}
	if err := report.SARIF(f, cases, versionString()); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write sarif: %w", err)
	}
	return nil
}

// sourcePath renders a file path the way reports name it: relative to the
// working directory with forward slashes, because code scanning rejects
// absolute paths and a CI job runs from the repository root. A path outside the
// working directory is kept as given.
func sourcePath(path string) string {
	if path == "" {
		return ""
	}
	if abs, err := filepath.Abs(path); err == nil {
		if wd, err := os.Getwd(); err == nil {
			if rel, err := filepath.Rel(wd, abs); err == nil && !strings.HasPrefix(rel, "..") {
				return filepath.ToSlash(rel)
			}
		}
	}
	return filepath.ToSlash(path)
}

func reportCases(source string, results []engine.Result) []report.Case {
	cases := make([]report.Case, len(results))
	for i, res := range results {
		cases[i] = report.Case{Source: sourcePath(source), Result: res}
	}
	return cases
}

// failOnNone disables finding-based gating. It is the default so that adding
// the flag to an existing pipeline is a deliberate act, never a surprise.
const failOnNone = "none"

// runCases executes either a job envelope (--job) or a file of test cases
// (--cases) and writes the sanitized result JSON.
//
// --cases closes the loop with `gen`, which emits a JSON array: before this the
// generated file had no command that would accept it back.
func runCases(args []string) error {
	return runCasesContext(context.Background(), args)
}

// The context seam tests ordinary HTTP cancellation without sending OS signals.
// Signal handling is enabled only for a validated fixed-request managed job.
func runCasesContext(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: vardrgate run (--job <file> | --cases <file>) [flags]

Executes authorization test cases and writes the result JSON.

Flags:
`)
		fs.PrintDefaults()
	}
	jobPath := fs.String("job", "", "path to a job envelope JSON file")
	casesPath := fs.String("cases", "", "path to a JSON array of test cases (as produced by `vardrgate gen`)")
	out := addOutputFlags(fs)
	failOn := fs.String("fail-on", failOnNone, "exit 2 when a finding at or above this severity is reported (none, info, low, medium, high, critical)")
	failOnInconclusive := fs.Bool("fail-on-inconclusive", false, "exit 4 when an identity with an allow or deny expectation could not be judged")
	allowPrivate := fs.Bool("allow-private-targets", false, "permit loopback and private-network targets (--cases only; a job envelope carries its own setting)")
	allowMutating := fs.Bool("allow-mutating", false, "confirm that replaying an unsafe method (POST/PUT/PATCH/DELETE) once per identity is intended")
	requirePreflight := fs.Bool("require-identity-preflight", false, "require at least one declared identity preflight (Runner compatibility guard)")
	strictPreflight := fs.Bool("strict-identity-preflight", false, "require principal preflight for every assessed credentialed identity")
	allowEnv := fs.Bool("allow-env", false, "expand environment references in trusted input definitions")
	literalJob := fs.Bool("literal-job", false, "assert that the job envelope is literal (--job only; required for managed execution)")
	guardPath := fs.String("request-guard", "", "NM-1 fixed-request projection (--job --literal-job only; permission is validated by Runner)")
	timeout := fs.Duration("timeout", 0, "per-request timeout (--cases only; 0 uses the client default)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if (*jobPath == "") == (*casesPath == "") {
		return errors.New("exactly one of --job or --cases is required")
	}
	if *literalJob && *jobPath == "" {
		return errors.New("--literal-job requires --job")
	}
	if *literalJob && *allowEnv {
		return errors.New("--allow-env cannot be combined with --literal-job")
	}
	if *guardPath != "" && (*jobPath == "" || !*literalJob || *allowMutating || flagProvided(fs, "strict-identity-preflight")) {
		return errors.New("--request-guard requires an unchanged literal job and no execution overrides")
	}
	if err := out.validate(); err != nil {
		return err
	}

	threshold, err := parseFailOn(*failOn)
	if err != nil {
		return err
	}

	var (
		results     []engine.Result
		payload     any
		interrupted bool
	)

	if *jobPath != "" {
		load := job.LoadLiteral
		if *allowEnv {
			load = job.Load
		}
		env, err := load(*jobPath)
		if err != nil {
			return err
		}
		tc := env.TestCase()
		if flagProvided(fs, "strict-identity-preflight") {
			tc.RequireIdentityPreflight = *strictPreflight
		}
		if *requirePreflight && !hasPreflight(tc) {
			return errors.New("identity preflight required but not declared")
		}
		if *allowMutating {
			tc.Mutating = true
		}
		cfg := env.ClientConfig()
		if *guardPath != "" {
			projection, err := requestguard.Load(*guardPath)
			if err != nil {
				return err
			}
			if err := requestguard.VerifyCase(env.Config.CaseSnapshotJSON, env.RawTestCase, projection.CaseHash); err != nil {
				return errors.New("request projection case mismatch")
			}
			binary, err := os.Executable()
			if err != nil || projection.CheckBinary(binary) != nil {
				return errors.New("request projection tool mismatch")
			}
			if projection.Execution.Timeout != env.Config.Execution.TimeoutSeconds || projection.Execution.MaxBytes != env.Config.Execution.MaxResponseBytes || projection.Execution.AllowPrivate != env.Config.Execution.AllowPrivateTargets {
				return errors.New("request projection options mismatch")
			}
			cfg.RequestGuard, err = requestguard.New(projection)
			if err != nil {
				return err
			}
		}
		runCtx := ctx
		stop := func() {}
		if *guardPath != "" {
			runCtx, stop = signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			out.atomic = true
		}
		eng := engine.New(client.NewWithConfig(nil, cfg))
		var res engine.Result
		if *guardPath != "" && *out.out != "" {
			res, err = eng.RunWithCheckpoint(runCtx, tc, func(progress engine.Result) error {
				return writeJSONAtomic(*out.out, progress)
			})
		} else {
			res, err = eng.Run(runCtx, tc)
		}
		interrupted = *guardPath != "" && runCtx.Err() != nil
		if err != nil {
			if !interrupted || !errors.Is(err, engine.ErrSetupFailed) {
				return runError(err)
			}
			// Setup did not establish its precondition. Do not invent executions.
			res = engine.Result{TestCaseID: tc.ID, Executions: []model.ExecutionResult{}, Findings: []model.Finding{}, Assessments: []model.Assessment{}}
		}
		if interrupted {
			res.Error = "execution_cancelled"
			for i := range res.Executions {
				if res.Executions[i].Error != "" {
					// Transport errors can contain a URL/query; retain no raw values.
					res.Executions[i].Error = "execution_cancelled"
				}
			}
		}
		results = []engine.Result{res}
		// A single job keeps emitting a single object, which is the shape
		// VardrRunner already uploads.
		payload = res
	} else {
		cases, digests, err := loadCasesWithDigests(*casesPath, *allowEnv)
		if err != nil {
			return err
		}
		if *allowMutating {
			for i := range cases {
				cases[i].Mutating = true
			}
		}
		if flagProvided(fs, "strict-identity-preflight") {
			for i := range cases {
				cases[i].RequireIdentityPreflight = *strictPreflight
			}
		}
		if err := validateSuite(cases, genScaffoldHint); err != nil {
			return err
		}
		if *requirePreflight {
			for _, tc := range cases {
				if !hasPreflight(tc) {
					return errors.New("identity preflight required but not declared")
				}
			}
		}
		cfg := client.Config{AllowPrivateTargets: *allowPrivate, Timeout: *timeout}
		eng := engine.New(client.NewWithConfig(nil, cfg))
		ctx := responsebudget.With(context.Background(), responsebudget.SuiteBytes)
		for _, tc := range cases {
			res, err := eng.Run(ctx, tc)
			if err != nil {
				return runError(fmt.Errorf("case %q: %w", tc.ID, err))
			}
			res.InputDigest = digests[tc.ID]
			results = append(results, res)
		}
		payload = results
	}

	source := *casesPath
	if *jobPath != "" {
		source = *jobPath
	}
	if err := out.emit(payload, reportCases(source, results)); err != nil {
		return err
	}
	if interrupted {
		code := exitInconclusive
		if len(results[0].Executions) == 0 || results[0].Unreached() {
			code = exitNotExecuted
		}
		return exitError{code: code, err: errors.New("managed execution interrupted")}
	}
	if err := gate(results, threshold); err != nil {
		return err
	}
	return gateInconclusive(results, *failOnInconclusive)
}

func runPolicy(args []string) error {
	const usage = "usage: vardrgate policy <run|validate> --policy <file> --base <url> --identities <file> [flags]\n       vardrgate policy <run|validate> --suite <file> [flags]"
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "run", "validate":
		return processPolicies(args[0], args[1:])
	case "-h", "--help", "help":
		fmt.Println(usage)
		return nil
	default:
		return fmt.Errorf("unknown policy subcommand %q (want: run or validate)", args[0])
	}
}

// Both commands bind and validate the same cases. Only run creates an HTTP client.
func processPolicies(command string, args []string) error {
	execute := command == "run"
	fs := flag.NewFlagSet("policy "+command, flag.ContinueOnError)
	fs.Usage = func() {
		description := "Compiles and validates policies locally without sending requests."
		if execute {
			description = "Compiles declarative policies against one environment and executes them."
		}
		fmt.Fprintf(fs.Output(), `Usage: vardrgate policy %[1]s --policy <file> --base <url> --identities <file> [flags]
       vardrgate policy %[1]s --suite <file> [--base <url>] [flags]

%[2]s

The identities file is a JSON array of identities whose "role" matches a key in
the policy's expect map. Credential values may reference environment variables
as ${VAR}, so the file can be committed next to the policy without secrets.

A suite file lists many policies with their path parameters and shares one
identities file between them. --base overrides the suite's base URL.

Flags:
`, command, description)
		fs.PrintDefaults()
	}
	policyPath := fs.String("policy", "", "path to the YAML policy file (required unless --suite)")
	suitePath := fs.String("suite", "", "path to a suite file listing many policies")
	baseURL := fs.String("base", "", "base URL of the environment under test (required with --policy; overrides the suite's base)")
	identitiesPath := fs.String("identities", "", "path to a JSON array of identities (required with --policy)")
	params := paramFlag{}
	fs.Var(&params, "param", "path parameter as name=value; repeat for each parameter")
	tenant := fs.String("tenant", "", "tenant the target object belongs to; enables cross_tenant_access without reading it from the response")
	allowMutating := fs.Bool("allow-mutating", false, "confirm that replaying an unsafe method (POST/PUT/PATCH/DELETE) once per identity is intended")
	caseID := fs.String("id", "", "test case id (default: derived from the endpoint)")
	allowEnv := fs.Bool("allow-env", false, "expand environment references in trusted policy and identity files")
	strictPreflight := fs.Bool("strict-identity-preflight", false, "require principal preflight for every assessed credentialed identity")
	var out outputs
	var failOn string
	var failOnInconclusive, allowPrivate bool
	var timeout time.Duration
	if execute {
		out = addOutputFlags(fs)
		fs.StringVar(&failOn, "fail-on", failOnNone, "exit 2 when a finding at or above this severity is reported (none, info, low, medium, high, critical)")
		fs.BoolVar(&failOnInconclusive, "fail-on-inconclusive", false, "exit 4 when an identity with an allow or deny expectation could not be judged")
		fs.BoolVar(&allowPrivate, "allow-private-targets", false, "permit loopback and private-network targets")
		fs.DurationVar(&timeout, "timeout", 0, "per-request timeout (0 uses the client default)")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	var threshold model.Severity
	var err error
	if execute {
		if err := out.validate(); err != nil {
			return err
		}
		threshold, err = parseFailOn(failOn)
		if err != nil {
			return err
		}
	} else if fs.NArg() != 0 {
		return errors.New("policy validate accepts flags only")
	}

	var cases []suite.Case
	var missingRoles []string
	if *suitePath != "" {
		// Per-policy bindings live in the suite file. Accepting them on the
		// command line as well would leave it unclear which one won.
		for name, set := range map[string]bool{
			"--policy": *policyPath != "", "--identities": *identitiesPath != "",
			"--param": len(params) > 0, "--tenant": *tenant != "", "--id": *caseID != "",
		} {
			if set {
				return fmt.Errorf("%s cannot be combined with --suite; set it in the suite file", name)
			}
		}
		s, err := suite.Load(*suitePath)
		if err != nil {
			return err
		}
		if !flagProvided(fs, "fail-on-inconclusive") {
			failOnInconclusive = s.FailOnInconclusive
		}
		var strictOverride *bool
		if flagProvided(fs, "strict-identity-preflight") {
			strictOverride = strictPreflight
		}
		cases, err = s.Compile(filepath.Dir(*suitePath), suite.Options{BaseOverride: *baseURL, AllowMutating: *allowMutating, RequireIdentityPreflight: strictOverride, LiteralEnvironment: !*allowEnv})
		if err != nil {
			return err
		}
	} else {
		for name, val := range map[string]string{"--policy": *policyPath, "--base": *baseURL, "--identities": *identitiesPath} {
			if val == "" {
				return fmt.Errorf("%s is required (or use --suite)", name)
			}
		}
		var tc model.AuthorizationTestCase
		tc, missingRoles, err = compilePolicy(*policyPath, *identitiesPath, policy.Bindings{
			LiteralEnvironment:       !*allowEnv,
			RequireIdentityPreflight: *strictPreflight,
			TestCaseID:               *caseID,
			BaseURL:                  *baseURL,
			PathParams:               params,
			ResourceTenantID:         *tenant,
			AllowMutating:            *allowMutating,
		})
		if err != nil {
			return err
		}
		if *strictPreflight && len(missingRoles) > 0 {
			return fmt.Errorf("strict policy requires every declared role to be bound. %s", report.MissingRoleWarning(missingRoles))
		}
		cases = []suite.Case{{Source: *policyPath, TestCase: tc}}
	}

	// Validate every case before any request is sent. Compilation does not catch
	// everything engine validation does, such as an unconfirmed unsafe method,
	// and finding that out at entry five means entries one to four already sent
	// live traffic.
	compiled := make([]model.AuthorizationTestCase, len(cases))
	for i, c := range cases {
		compiled[i] = c.TestCase
	}
	if err := validateSuite(compiled, ""); err != nil {
		return err
	}
	if !execute {
		summary := terminalStyle(os.Stdout, "92", "Validated "+plural(len(cases), "case", "cases")+".") + "\n"
		if len(missingRoles) > 0 {
			summary += terminalStyle(os.Stdout, "33", report.MissingRoleWarning(missingRoles)) + "\n"
		}
		_, err := fmt.Print(summary)
		return err
	}

	cfg := client.Config{AllowPrivateTargets: allowPrivate, Timeout: timeout}
	eng := engine.New(client.NewWithConfig(nil, cfg))
	results := make([]engine.Result, 0, len(cases))
	reported := make([]report.Case, 0, len(cases))
	ctx := responsebudget.With(context.Background(), responsebudget.SuiteBytes)
	for _, c := range cases {
		res, err := eng.Run(ctx, c.TestCase)
		if err != nil {
			if *suitePath == "" {
				return runError(fmt.Errorf("case %q: %w", c.TestCase.ID, err))
			}
			// In a suite, one entry's failed setup must not hide every later
			// result or suppress the reports. It is recorded as not run, the
			// rest continue, and gate exits 3.
			res = engine.Result{
				TestCaseID: c.TestCase.ID,
				Executions: []model.ExecutionResult{},
				Findings:   []model.Finding{},
				Error:      err.Error(),
			}
		}
		res.MissingPolicyRoles = missingRoles
		results = append(results, res)
		reported = append(reported, report.Case{Source: sourcePath(c.Source), Result: res})
	}

	// A single policy keeps emitting a single object, as it always has; a
	// suite emits an array, matching `run --cases`.
	var payload any = results
	if *suitePath == "" {
		payload = results[0]
	}
	if err := out.emit(payload, reported); err != nil {
		return err
	}
	if err := gate(results, threshold); err != nil {
		return err
	}
	return gateInconclusive(results, failOnInconclusive)
}

func compilePolicy(policyPath, identitiesPath string, b policy.Bindings) (model.AuthorizationTestCase, []string, error) {
	p, err := policy.Load(policyPath)
	if err != nil {
		return model.AuthorizationTestCase{}, nil, err
	}
	loadIdentities := policy.LoadIdentities
	if b.LiteralEnvironment {
		loadIdentities = policy.LoadLiteralIdentities
	}
	b.Identities, err = loadIdentities(identitiesPath)
	if err != nil {
		return model.AuthorizationTestCase{}, nil, err
	}
	tc, err := p.Compile(b)
	if err != nil {
		return model.AuthorizationTestCase{}, nil, err
	}
	return tc, p.MissingRoles(tc.Identities), nil
}

// runDemo executes the bundled policy against a local vulnerable fixture so a
// first run proves the tool works without any setup.
func runDemo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: vardrgate demo [flags]

Starts a deliberately broken profile API on loopback, runs the bundled policy
against it, and reports the findings. Nothing leaves the machine.

Flags:
`)
		fs.PrintDefaults()
	}
	outPath := fs.String("out", "", "path to write the result JSON (default: summary only)")
	failOn := fs.String("fail-on", failOnNone, "exit 2 when a finding at or above this severity is reported")
	if err := fs.Parse(args); err != nil {
		return err
	}
	threshold, err := parseFailOn(*failOn)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	res, err := demo.Run(ctx)
	if err != nil {
		return err
	}

	if *outPath != "" {
		if err := writeJSON(*outPath, res); err != nil {
			return err
		}
	}
	fmt.Print(demoNarrative(res))
	return gate([]engine.Result{res}, threshold)
}

// demoNarrative renders the demo result for a human reading a terminal. Every
// other command emits JSON on stdout for a machine; this one exists to be read.
func demoNarrative(res engine.Result) string {
	var b strings.Builder
	b.WriteString("\nVardrGate demo — a profile API that enforces nothing.\n")
	b.WriteString("Policy: only the owner may read /users/{user_id}/profile.\n\n")

	report.TextCase(&b, res)
	if len(res.Findings) == 0 {
		b.WriteString("(That is unexpected for this fixture.)\n")
		return b.String()
	}
	b.WriteString("\nThe same policy runs against a real environment with:\n")
	b.WriteString("  vardrgate policy run --policy examples/profile_ownership.policy.yaml \\\n")
	b.WriteString("      --base https://api.example.com --param user_id=42 \\\n")
	b.WriteString("      --identities identities.json --fail-on high\n")
	return b.String()
}

// gate turns a run into an exit code: nothing tested outranks anything found,
// because a finding count of zero means nothing when no request succeeded.
//
// The check is per case, not across the suite. A target that dies after the
// first case leaves the rest reaching nothing while the suite-wide ratio still
// looks partial — which is exactly the green-but-tested-nothing result this
// exists to prevent.
func gate(results []engine.Result, threshold model.Severity) error {
	var unreached, notRun []string
	for _, res := range results {
		if res.PreflightFailed() {
			return exitError{code: exitNotExecuted, err: errors.New("identity preflight failed; authorization requests were not executed")}
		}
		if res.Error != "" {
			notRun = append(notRun, fmt.Sprintf("%s (%s)", res.TestCaseID, res.Error))
		}
		if res.Unreached() {
			unreached = append(unreached, res.TestCaseID)
		}
	}
	if len(notRun) > 0 {
		return exitError{
			code: exitNotExecuted,
			err:  fmt.Errorf("%s could not run, so nothing was tested for them: %s", plural(len(notRun), "case", "cases"), strings.Join(notRun, "; ")),
		}
	}
	if len(unreached) > 0 {
		return exitError{
			code: exitNotExecuted,
			err: fmt.Errorf("%s reached nothing — every identity failed to connect, so nothing was tested: %s",
				plural(len(unreached), "case", "cases"), strings.Join(unreached, ", ")),
		}
	}

	if threshold == "" {
		return nil
	}
	var breaching []model.Finding
	for _, res := range results {
		for _, f := range res.Findings {
			if f.Severity.Rank() >= threshold.Rank() {
				breaching = append(breaching, f)
			}
		}
	}
	if len(breaching) == 0 {
		return nil
	}
	return exitError{
		code: exitFindings,
		err:  fmt.Errorf("%s at or above %s: %s", plural(len(breaching), "finding", "findings"), threshold, summarize(breaching)),
	}
}

func hasPreflight(tc model.AuthorizationTestCase) bool {
	if tc.WriteVerification != nil && tc.WriteVerification.Identity.Preflight != nil {
		return true
	}
	for _, identity := range tc.Identities {
		if identity.Preflight != nil {
			return true
		}
	}
	return false
}

func flagProvided(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// runError maps an engine failure to the right exit code. A failed setup step
// means the preconditions were never met, so nothing was tested — the same
// situation as a target that could not be reached, and the same exit code.
func runError(err error) error {
	if errors.Is(err, engine.ErrSetupFailed) {
		return exitError{code: exitNotExecuted, err: err}
	}
	return err
}

// gateInconclusive fails an opted-in run in which some expectation could not be
// judged. It runs after gate, so "not tested" and threshold findings keep their
// codes and precedence; without the flag the exit code is unchanged.
func gateInconclusive(results []engine.Result, enabled bool) error {
	if !enabled {
		return nil
	}
	var lines []string
	for _, res := range results {
		for _, a := range res.Inconclusive() {
			lines = append(lines, res.TestCaseID+": "+report.Explain(a))
		}
	}
	if len(lines) == 0 {
		return nil
	}
	return exitError{
		code: exitInconclusive,
		err:  fmt.Errorf("%s: %s", plural(len(lines), "inconclusive assessment", "inconclusive assessments"), strings.Join(lines, "; ")),
	}
}

// parseFailOn resolves the --fail-on value. An empty Severity means no gating.
func parseFailOn(s string) (model.Severity, error) {
	if strings.EqualFold(strings.TrimSpace(s), failOnNone) {
		return "", nil
	}
	sev, ok := model.ParseSeverity(s)
	if !ok {
		return "", fmt.Errorf("invalid --fail-on %q (want none, info, low, medium, high, or critical)", s)
	}
	return sev, nil
}

// summarize renders breaching findings as "category (severity)" counts, most
// severe first, for the one line a CI log will actually show.
func summarize(findings []model.Finding) string {
	counts := map[string]int{}
	worst := map[string]model.Severity{}
	for _, f := range findings {
		key := string(f.Category)
		counts[key]++
		if f.Severity.Rank() > worst[key].Rank() {
			worst[key] = f.Severity
		}
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if ri, rj := worst[keys[i]].Rank(), worst[keys[j]].Rank(); ri != rj {
			return ri > rj
		}
		return keys[i] < keys[j]
	})
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s x%d (%s)", k, counts[k], worst[k]))
	}
	return strings.Join(parts, ", ")
}

func plural(n int, singular, plural string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, singular)
	}
	return fmt.Sprintf("%d %s", n, plural)
}

// validateSuite checks every case before any of them runs and reports all the
// problems together. A suite generated by `vardrgate gen` is a scaffold with
// empty credentials; discovering that one case at a time, after each partial
// run, is the wrong way to find out. hint, when set, is appended to the error.
func validateSuite(cases []model.AuthorizationTestCase, hint string) error {
	if len(cases) > 128 {
		return errors.New("suite exceeds the 128-case limit")
	}
	var problems []string
	var dispatches int
	for i, tc := range cases {
		dispatches += engine.DispatchBudget(tc)
		if dispatches > 512 {
			return errors.New("suite exceeds the aggregate request budget")
		}
		if err := engine.Validate(tc); err != nil {
			label := tc.ID
			if label == "" {
				label = fmt.Sprintf("cases[%d]", i)
			}
			problems = append(problems, fmt.Sprintf("  %s: %s", label, err))
		}
	}
	if len(problems) == 0 {
		return nil
	}
	msg := fmt.Sprintf("%s could not be run:\n%s", plural(len(problems), "case", "cases"), strings.Join(problems, "\n"))
	if hint != "" {
		msg += "\n\n" + hint
	}
	return errors.New(msg)
}

// genScaffoldHint explains the most common reason a --cases suite fails
// validation.
const genScaffoldHint = "Cases from `vardrgate gen` require review — confirm every TODO permission, bind resources and fill in credential references before running them."

// loadCases reads a JSON array of test cases, also accepting a single object so
// a hand-written case does not have to be wrapped in brackets.
func loadCases(path string) ([]model.AuthorizationTestCase, error) {
	cases, _, err := loadCasesWithDigests(path, true)
	return cases, err
}

func loadCasesWithDigests(path string, allowEnv bool) ([]model.AuthorizationTestCase, map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read cases: %w", err)
	}
	cases, digests, err := caseTemplates(data)
	if err != nil {
		return nil, nil, err
	}
	if allowEnv {
		for i := range cases {
			if err := secretref.ExpandCase(&cases[i]); err != nil {
				return nil, nil, fmt.Errorf("case %q: %w", cases[i].ID, err)
			}
		}
	}
	return cases, digests, nil
}

// writeJSON writes v as indented JSON to path, or to stdout when path is empty.
func writeJSON(path string, v any) error {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode result: %w", err)
	}
	out = append(out, '\n')
	if path == "" {
		_, err = os.Stdout.Write(out)
		return err
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		return fmt.Errorf("write result: %w", err)
	}
	return nil
}

// writeJSONAtomic publishes a complete guarded result without truncating an
// existing destination first. A forced process exit can still prevent output;
// this best-effort write adds no grace period or deadline extension.
func writeJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode result: %w", err)
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".vardrgate-result-*")
	if err != nil {
		return fmt.Errorf("write result: %w", err)
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(append(data, '\n')); err != nil {
		_ = f.Close()
		return fmt.Errorf("write result: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write result: %w", err)
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return fmt.Errorf("write result: %w", err)
	}
	return nil
}

// paramFlag collects repeated --param name=value flags.
type paramFlag map[string]string

func (p paramFlag) String() string {
	if len(p) == 0 {
		return ""
	}
	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+p[k])
	}
	return strings.Join(parts, ",")
}

func (p paramFlag) Set(v string) error {
	name, value, ok := strings.Cut(v, "=")
	if !ok || strings.TrimSpace(name) == "" {
		return fmt.Errorf("expected name=value, got %q", v)
	}
	p[strings.TrimSpace(name)] = value
	return nil
}
