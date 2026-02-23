
# scopeout

Fast in-scope domain/URL filter, written in Go.

Reads domains or URLs from **stdin or a file** and prints only those matching your defined scope.

## Install

```bash
go install github.com/AliHzSec/scopeout@latest
```

## Usage

```
scopeout v1.0.0 - Filter in-scope subdomains & URLs from input

Usage:
  ./scopeout [flags]

Flags:
INPUT:
   -i, -input string  input file (default: stdin)

SCOPE:
   -s, -scope string  scope file path or expression like '*.target.com|*.target.io' (default: ./SCOPE)

FILTER:
   -r, -reverse  reverse match: only show out-of-scope items

OUTPUT:
   -o, -output string  output file (default: stdout)
   -S, -silent         silent mode: suppress all logs, only print results
```

## Examples

```bash
# pipe from stdin
cat urls.txt | scopeout -s '*.target.com'

# from file, with expression scope
scopeout -i urls.txt -s '*.target.com|*.target.io'

# use a SCOPE file
scopeout -i urls.txt -s ./SCOPE

# reverse: show out-of-scope only
scopeout -i urls.txt -s '*.target.com' -r

# silent + save to file
scopeout -i urls.txt -s '*.target.com' -S -o results.txt

```

## SCOPE File Format

```
# in-scope
*.target.com
*.staging.target.io
api.example.org

# out-of-scope (prefix with !)
! private.target.com
! admin.target.com

```

If `-s` is not provided, scopeout automatically searches for a `SCOPE` file starting from the current directory up to the filesystem root.

## Pipeline Example

```bash
subfinder -d target.com -silent | scopeout -s '*.target.com' | httpx -silent
```