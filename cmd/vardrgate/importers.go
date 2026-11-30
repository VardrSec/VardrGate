package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/VardrSec/vardrgate/internal/coverage"
	"github.com/VardrSec/vardrgate/internal/discover"
	"github.com/VardrSec/vardrgate/internal/engine"
	"github.com/VardrSec/vardrgate/internal/model"
	"github.com/VardrSec/vardrgate/internal/openapi"
	"github.com/VardrSec/vardrgate/internal/postman"
	"github.com/VardrSec/vardrgate/internal/scaffold"
)

// genTestCases reads an OpenAPI spec or Postman collection and writes starter
// authorization test cases as a JSON array (to --out or stdout). The output is
// a scaffold: fill in credential values before running it with `vardrgate run
// --cases`.
func genTestCases(args []string) error {
	fs := flag.NewFlagSet("gen", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: vardrgate gen (--spec <file> | --postman <file>) [flags]

Generates review-only authorization cases, one per operation. Confirm each TODO
permission and bind identities/resources before running "vardrgate run --cases".

Flags:
`)
		fs.PrintDefaults()
	}
	specPath := fs.String("spec", "", "path to an OpenAPI 3 JSON spec")
	postmanPath := fs.String("postman", "", "path to a Postman v2.1 collection JSON")
	baseURL := fs.String("base", "", "base URL to target instead of the spec/collection's own")
	outPath := fs.String("out", "", "path to write the generated cases (default: stdout)")
	harPath := fs.String("har", "", "optional HAR captured traffic to correlate with --spec, offline")
	hypothesesPath := fs.String("hypotheses", "", "write unconfirmed discovery hypotheses as JSON (requires --spec)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if (*specPath == "") == (*postmanPath == "") {
		return errors.New("exactly one of --spec or --postman is required")
	}
	if (*harPath != "" || *hypothesesPath != "") && *specPath == "" {
		return errors.New("--har and --hypotheses require --spec")
	}
	if *harPath != "" && *hypothesesPath == "" {
		return errors.New("--har requires --hypotheses to retain reviewable guidance")
	}
	if *outPath != "" && *hypothesesPath != "" {
		a, _ := filepath.Abs(*outPath)
		b, _ := filepath.Abs(*hypothesesPath)
		if a == b {
			return errors.New("--out and --hypotheses must be different files")
		}
	}

	var cases []model.AuthorizationTestCase
	var hypotheses []discover.Candidate
	if *specPath != "" {
		data, err := os.ReadFile(*specPath)
		if err != nil {
			return fmt.Errorf("read spec: %w", err)
		}
		spec, err := openapi.Parse(data)
		if err != nil {
			return err
		}
		cases = spec.GenerateTestCases(*baseURL)
		var har []byte
		if *harPath != "" {
			har, err = discover.ReadHAR(*harPath)
			if err != nil {
				return fmt.Errorf("read HAR: %w", err)
			}
		}
		hypotheses, err = discover.Candidates(spec, *baseURL, har)
		if err != nil {
			return err
		}
	} else {
		data, err := os.ReadFile(*postmanPath)
		if err != nil {
			return fmt.Errorf("read collection: %w", err)
		}
		coll, err := postman.Parse(data)
		if err != nil {
			return err
		}
		cases = coll.GenerateTestCases(*baseURL)
	}
	discover.ReviewCases(cases)

	out, err := scaffold.MarshalCases(cases)
	if err != nil {
		return err
	}
	if *hypothesesPath != "" {
		if err := writeJSON(*hypothesesPath, hypotheses); err != nil {
			return err
		}
	}
	if *outPath == "" {
		_, err = os.Stdout.Write(out)
		return err
	}
	if err := os.WriteFile(*outPath, out, 0o644); err != nil {
		return fmt.Errorf("write cases: %w", err)
	}
	return nil
}

// reportCoverage reads case definitions and optional saved results entirely offline.
func reportCoverage(args []string) error {
	fs := flag.NewFlagSet("coverage", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: vardrgate coverage --spec <file> --cases <file> [flags]

Show which OpenAPI operations have case definitions, ran, and have conclusive evidence.
Supply saved Gate JSON results to measure execution. No requests are sent.

Flags:
`)
		fs.PrintDefaults()
	}
	specPath := fs.String("spec", "", "path to an OpenAPI 3 JSON spec (required)")
	casesPath := fs.String("cases", "", "path to an unresolved JSON case object or array (required)")
	var resultPaths []string
	fs.Func("results", "saved Gate JSON result object or array (repeat for each file)", func(path string) error {
		resultPaths = append(resultPaths, path)
		return nil
	})
	allowUnbound := fs.Bool("allow-unbound-result", false, "allow digestless results to match by unique case ID")
	legacy := fs.Bool("legacy", false, "write the original definition-only tested/untested JSON")
	outPath := fs.String("out", "", "path to write the report (default: stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *specPath == "" || *casesPath == "" {
		return errors.New("--spec and --cases are required")
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected argument; use --results for each saved result file")
	}
	if *legacy && len(resultPaths) != 0 {
		return errors.New("--legacy cannot be used with --results")
	}
	if *allowUnbound && len(resultPaths) == 0 {
		return errors.New("--allow-unbound-result requires --results")
	}

	specData, err := os.ReadFile(*specPath)
	if err != nil {
		return fmt.Errorf("read spec: %w", err)
	}
	spec, err := openapi.Parse(specData)
	if err != nil {
		return err
	}

	objects, err := coverageObjects(*casesPath)
	if err != nil {
		return fmt.Errorf("read cases: %w", err)
	}
	cases := make([]model.AuthorizationTestCase, len(objects))
	evidence := coverage.Evidence{Supplied: len(resultPaths) != 0, AllowUnbound: *allowUnbound}
	evidence.Digests = make([]string, len(objects))
	for i, raw := range objects {
		if err := json.Unmarshal(raw, &cases[i]); err != nil {
			return fmt.Errorf("parse case %d: %w", i, err)
		}
		// Apply the run command's digest rules to each original template, even
		// when multiple definitions share an ID. Never resolve credential values.
		if evidence.Supplied && portableRegression(cases[i]) == nil {
			evidence.Digests[i] = inputDigest(raw)
		}
	}
	for _, path := range resultPaths {
		results, err := readCoverageResults(path)
		if err != nil {
			return fmt.Errorf("read results %q: %w", path, err)
		}
		evidence.Results = append(evidence.Results, results...)
	}

	report := coverage.Analyze(spec, cases, evidence)
	if *legacy {
		return writeJSON(*outPath, report.Legacy())
	}
	return writeJSON(*outPath, report)
}

// Gate writes a single result for a policy and an array for a suite.
func coverageObjects(path string) ([]json.RawMessage, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	data = bytes.TrimSpace(data)
	if len(data) > 0 && data[0] == '{' {
		return []json.RawMessage{data}, nil
	}
	var objects []json.RawMessage
	if err := json.Unmarshal(data, &objects); err != nil || objects == nil {
		return nil, errors.New("expected a JSON object or array of objects")
	}
	for i, raw := range objects {
		if raw[0] != '{' {
			return nil, fmt.Errorf("entry %d: expected a JSON object", i)
		}
	}
	return objects, nil
}

func readCoverageResults(path string) ([]engine.Result, error) {
	objects, err := coverageObjects(path)
	if err != nil {
		return nil, err
	}
	results := make([]engine.Result, len(objects))
	for i, raw := range objects {
		// The wire format always contains executions, including null for a case
		// that failed before running. Other JSON reports can also contain case IDs.
		var shape struct {
			ID         *string         `json:"test_case_id"`
			Executions json.RawMessage `json:"executions"`
		}
		if err := json.Unmarshal(raw, &shape); err != nil || shape.ID == nil || shape.Executions == nil {
			return nil, fmt.Errorf("entry %d: expected a Gate result with test_case_id and executions", i)
		}
		if err := json.Unmarshal(raw, &results[i]); err != nil {
			return nil, fmt.Errorf("entry %d: invalid Gate result: %w", i, err)
		}
	}
	return results, nil
}
