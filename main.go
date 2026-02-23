package main

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
)

const version = "1.0.0"

// Options holds all CLI options
type Options struct {
	scope   string
	input   string
	reverse bool
	silent  bool
	output  string
}

var opts Options

// Scope holds compiled in/out scope regexes
type Scope struct {
	inScope  *regexp.Regexp
	outScope *regexp.Regexp
}

var rScopeEntry = regexp.MustCompile(`^[a-z0-9.*-]{4,253}$`)
var rDomain = regexp.MustCompile(`(?i)^(?:[a-z0-9-]{1,10}://)?([a-z0-9.\-]{4,253})(?:[^a-z0-9.\-]|$)`)

func scopeEntryToRegex(entry string) (string, error) {
	entry = strings.ToLower(strings.TrimSpace(entry))
	if !rScopeEntry.MatchString(entry) || !strings.Contains(entry, ".") {
		return "", fmt.Errorf("bad scope entry: %q", entry)
	}
	if strings.HasPrefix(entry, "*.") {
		// *.target.com also matches target.com
		entry = "^" + entry[2:]
	}
	entry = strings.ReplaceAll(entry, ".", `\.`)
	entry = strings.ReplaceAll(entry, "*", `.{1,253}`)
	entry = strings.ReplaceAll(entry, "^", `(?:.{1,253}\.)?`)
	return entry, nil
}

func newScopeFromFile(path string) (*Scope, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read scope file %q: %v", path, err)
	}

	var inParts, outParts []string

	for lineno, line := range strings.Split(string(data), "\n") {
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		isIn := true
		if strings.HasPrefix(line, "!") || strings.HasPrefix(line, "- ") || strings.HasPrefix(line, "/") {
			line = strings.TrimSpace(line[1:])
			isIn = false
		}

		rx, err := scopeEntryToRegex(line)
		if err != nil {
			return nil, fmt.Errorf("%v in %s at line %d", err, path, lineno+1)
		}

		if isIn {
			inParts = append(inParts, rx)
		} else {
			outParts = append(outParts, rx)
		}
	}

	if len(inParts) == 0 {
		return nil, fmt.Errorf("no in-scope entries found in %q", path)
	}

	inRx := regexp.MustCompile("(?i)^(?:" + strings.Join(inParts, "|") + ")$")

	var outRx *regexp.Regexp
	if len(outParts) > 0 {
		outRx = regexp.MustCompile("(?i)^(?:" + strings.Join(outParts, "|") + ")$")
	} else {
		outRx = regexp.MustCompile(`^$`) // never matches
	}

	return &Scope{inScope: inRx, outScope: outRx}, nil
}

func newScopeFromExpr(expr string) (*Scope, error) {
	expr = strings.ToLower(strings.TrimSpace(expr))
	if !strings.Contains(expr, ".") && !strings.Contains(expr, "*") {
		return nil, fmt.Errorf("invalid scope expression: %q", expr)
	}
	if match, _ := regexp.MatchString(`^[a-z0-9.|*\-]{3,}$`, expr); !match {
		return nil, fmt.Errorf("invalid scope expression: %q", expr)
	}

	var parts []string
	for _, entry := range strings.Split(expr, "|") {
		rx, err := scopeEntryToRegex(entry)
		if err != nil {
			return nil, err
		}
		parts = append(parts, rx)
	}

	inRx := regexp.MustCompile("(?i)^(?:" + strings.Join(parts, "|") + ")$")
	outRx := regexp.MustCompile(`^$`)
	return &Scope{inScope: inRx, outScope: outRx}, nil
}

func (s *Scope) match(domain string) bool {
	domain = strings.ToLower(domain)
	if s.outScope.MatchString(domain) {
		return false
	}
	return s.inScope.MatchString(domain)
}

// findNearestScopeFile walks up from cwd looking for a SCOPE file
func findNearestScopeFile() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}

	for {
		candidate := dir + "/SCOPE"
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
		parent := dir[:strings.LastIndex(dir, "/")]
		if parent == dir || parent == "" {
			break
		}
		dir = parent
	}
	return "", fmt.Errorf("SCOPE file not found in any parent directory")
}

func configureOutput() {
	if opts.silent {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
	}
}

func main() {
	flagSet := goflags.NewFlagSet()
	flagSet.SetDescription(fmt.Sprintf("scopeout v%s - Filter in-scope subdomains & URLs from input", version))

	flagSet.CreateGroup("input", "Input",
		flagSet.StringVarP(&opts.input, "input", "i", "", "input file (default: stdin)"),
	)
	flagSet.CreateGroup("scope", "Scope",
		flagSet.StringVarP(&opts.scope, "scope", "s", "", "scope file path or expression like '*.target.com|*.target.io' (default: ./SCOPE)"),
	)
	flagSet.CreateGroup("filter", "Filter",
		flagSet.BoolVarP(&opts.reverse, "reverse", "r", false, "reverse match: only show out-of-scope items"),
	)
	flagSet.CreateGroup("output", "Output",
		flagSet.StringVarP(&opts.output, "output", "o", "", "output file (default: stdout)"),
		flagSet.BoolVarP(&opts.silent, "silent", "S", false, "silent mode: suppress all logs, only print results"),
	)

	if err := flagSet.Parse(); err != nil {
		gologger.Fatal().Msgf("Could not parse flags: %v", err)
	}

	configureOutput()

	// Resolve scope
	var scope *Scope
	var err error

	scopeSrc := opts.scope
	if scopeSrc == "" {
		// try to find nearest SCOPE file
		scopeSrc, err = findNearestScopeFile()
		if err != nil {
			gologger.Fatal().Msgf("No scope specified and %v", err)
		}
		gologger.Info().Msgf("Using scope file: %s", scopeSrc)
	}

	// Try as file first
	if _, statErr := os.Stat(scopeSrc); statErr == nil {
		scope, err = newScopeFromFile(scopeSrc)
		if err != nil {
			gologger.Fatal().Msgf("Scope file error: %v", err)
		}
		gologger.Info().Msgf("Loaded scope from file: %s", scopeSrc)
	} else {
		// Try as expression
		scope, err = newScopeFromExpr(scopeSrc)
		if err != nil {
			gologger.Fatal().Msgf("Invalid scope expression %q: %v", scopeSrc, err)
		}
		gologger.Info().Msgf("Using scope expression: %s", scopeSrc)
	}

	// Resolve input reader
	var reader *bufio.Scanner
	if opts.input != "" {
		f, err := os.Open(opts.input)
		if err != nil {
			gologger.Fatal().Msgf("Cannot open input file: %v", err)
		}
		defer f.Close()
		reader = bufio.NewScanner(f)
		gologger.Info().Msgf("Reading from file: %s", opts.input)
	} else {
		stat, _ := os.Stdin.Stat()
		if (stat.Mode() & os.ModeCharDevice) != 0 {
			// tty - no piped input
			flagSet.CommandLine.Usage()
			os.Exit(1)
		}
		reader = bufio.NewScanner(os.Stdin)
		gologger.Info().Msg("Reading from stdin")
	}

	// Resolve output writer
	var writer *bufio.Writer
	if opts.output != "" {
		f, err := os.OpenFile(opts.output, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if err != nil {
			gologger.Fatal().Msgf("Cannot open output file: %v", err)
		}
		defer f.Close()
		writer = bufio.NewWriter(f)
		defer writer.Flush()
	} else {
		writer = bufio.NewWriter(os.Stdout)
		defer writer.Flush()
	}

	// Process lines
	var inCount, outCount int64
	for reader.Scan() {
		line := reader.Text()
		lower := strings.ToLower(line)

		match := rDomain.FindStringSubmatch(lower)
		if match == nil {
			continue
		}
		domain := match[1]

		inScope := scope.match(domain)
		shouldPrint := inScope != opts.reverse // XOR

		if shouldPrint {
			fmt.Fprintln(writer, line)
			inCount++
		} else {
			outCount++
		}
	}

	if err := reader.Err(); err != nil {
		gologger.Error().Msgf("Error reading input: %v", err)
	}

	gologger.Info().Msgf("Done — in-scope: %d, out-of-scope: %d", inCount, outCount)
}
