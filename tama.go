package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// ─────────────────────────────────────────────
//  VERSION
// ─────────────────────────────────────────────

const version = "2.0.0"

// ─────────────────────────────────────────────
//  COLORS
// ─────────────────────────────────────────────

const (
	reset  = "\033[0m"
	bold   = "\033[1m"
	red    = "\033[31m"
	green  = "\033[32m"
	yellow = "\033[33m"
	cyan   = "\033[36m"
	gray   = "\033[90m"
	white  = "\033[97m"
)

// ─────────────────────────────────────────────
//  BANNER
// ─────────────────────────────────────────────

func banner() {
	fmt.Printf("%s%s", cyan, bold)
	fmt.Println(`
 ████████╗ █████╗ ███╗   ███╗ █████╗ 
    ██╔══╝██╔══██╗████╗ ████║██╔══██╗
    ██║   ███████║██╔████╔██║███████║
    ██║   ██╔══██║██║╚██╔╝██║██╔══██║
    ██║   ██║  ██║██║ ╚═╝ ██║██║  ██║
    ╚═╝   ╚═╝  ╚═╝╚═╝     ╚═╝╚═╝  ╚═╝`)
	fmt.Printf("%s", reset)
	fmt.Printf("  %sTama v%s%s — Sensitive File Scanner\n", bold, version, reset)
	fmt.Printf("  %sPlatform: %s/%s%s\n\n", gray, runtime.GOOS, runtime.GOARCH, reset)
}

// ─────────────────────────────────────────────
//  BUILT-IN TARGET FILE LIST
// ─────────────────────────────────────────────

// knownTargets: all lowercase for case-insensitive matching
var knownTargets = []string{
	// Environment
	".env",
	".env.local",
	".env.production",
	".env.prod",
	".env.development",
	".env.dev",
	".env.staging",
	".env.test",
	".env.backup",
	".env.bak",
	".env.old",
	".env.example", // leaks key names
	".env.sample",

	// Generic config
	"config.json",
	"config.yaml",
	"config.yml",
	"config.toml",
	"config.ini",
	"configuration.json",
	"settings.py",
	"local_settings.py",
	"application.properties",
	"application.yml",
	"application.yaml",
	"appsettings.json",
	"appsettings.development.json",
	"appsettings.production.json",
	"secrets.json",
	"secret.json",
	"secrets.yaml",
	"secrets.yml",

	// Cloud / infra
	"credentials",
	"credentials.json",
	"serviceaccountkey.json",
	"service_account.json",
	"gcloud.json",
	"client_secret.json",
	"client_secrets.json",
	"terraform.tfvars",
	"terraform.tfvars.json",
	"terraform.tfstate",
	"kubeconfig",
	".kube/config",

	// SSH / keys
	"id_rsa",
	"id_ed25519",
	"id_dsa",
	"id_ecdsa",
	"known_hosts",

	// Web / CMS
	"wp-config.php",
	".htpasswd",
	".htaccess",
	"database.yml",
	"database.yaml",
	"database.php",
	"db.php",
	"connect.php",
	"db_connect.php",

	// Package managers
	".npmrc",
	".yarnrc",
	".pypirc",
	".netrc",
	"_netrc",
	".pgpass",
	".my.cnf",
	".boto",
	".s3cfg",

	// Docker
	"docker-compose.yml",
	"docker-compose.yaml",
	".dockerenv",

	// Git
	".git-credentials",
	"git-credentials",

	// CI/CD
	".travis.yml",
	"circle.yml",
	".circleci/config.yml",
	"jenkinsfile",

	// Misc
	".bash_history",
	".zsh_history",
	".fish_history",
	".sh_history",
	"passwd",
	"shadow",
}

// sensitiveExtensions: file extension-based catch-all
var sensitiveExtensions = []string{
	".pem", ".key", ".p12", ".pfx", ".cer", ".crt",
	".ppk", ".jks", ".keystore", ".token", ".secret", ".sql",
}

// ─────────────────────────────────────────────
//  SKIP DIRS (SYSTEM HANG AVOIDANCE)
// ─────────────────────────────────────────────

var skipDirs = map[string]bool{
	"System Volume Information": true,
	"$RECYCLE.BIN":              true,
	"$WinREAgent":               true,
	"Recovery":                  true,
	"Config.Msi":                true,
}

// ─────────────────────────────────────────────
//  MATCH LOGIC
// ─────────────────────────────────────────────

// isKnownTarget checks if a filename matches known sensitive files
func isKnownTarget(name string) bool {
	lower := strings.ToLower(name)

	// Extension match
	for _, ext := range sensitiveExtensions {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}

	// .env.* wildcard — any variant
	if strings.HasPrefix(lower, ".env") {
		return true
	}

	// Exact match
	for _, t := range knownTargets {
		if lower == t {
			return true
		}
	}

	return false
}

// isCustomTarget checks if filename matches the user-specified -f name
func isCustomTarget(name string, target string) bool {
	return strings.EqualFold(name, target)
}

// ─────────────────────────────────────────────
//  READ FILE CONTENT (cat-style, raw)
// ─────────────────────────────────────────────

func readContent(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Sprintf("[could not read: %v]", err)
	}
	defer f.Close()

	var sb strings.Builder
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 2*1024*1024), 2*1024*1024) // 2MB per line buffer

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		sb.WriteString(scanner.Text())
		sb.WriteString("\n")
		// Safety cap: don't dump huge binary/sql dumps fully
		if lineNum >= 5000 {
			sb.WriteString(fmt.Sprintf("\n  ... [truncated after 5000 lines] ...\n"))
			break
		}
	}

	if lineNum == 0 {
		return "[empty file]"
	}
	return sb.String()
}

// ─────────────────────────────────────────────
//  PRINT SINGLE FILE
// ─────────────────────────────────────────────

func printSingleFile(out io.Writer, path string, name string, size int64, modTime string, content string, counter int) {
	divider := strings.Repeat("─", 66)

	fmt.Fprintf(out, "%s%s%s\n", cyan, divider, reset)
	fmt.Fprintf(out, "  %s[%d] FILE FOUND%s\n", bold, counter, reset)
	fmt.Fprintf(out, "%s%s%s\n", cyan, divider, reset)
	fmt.Fprintf(out, "  %sName     :%s %s%s%s\n", gray, reset, bold, name, reset)
	fmt.Fprintf(out, "  %sLocation :%s %s\n", gray, reset, path)
	fmt.Fprintf(out, "  %sSize     :%s %d bytes\n", gray, reset, size)
	fmt.Fprintf(out, "  %sModified :%s %s\n", gray, reset, modTime)
	fmt.Fprintln(out)

	fmt.Fprintf(out, "  %s%s▼ CONTENT%s\n", bold, yellow, reset)
	fmt.Fprintf(out, "  %s%s%s\n", gray, strings.Repeat("·", 60), reset)

	lines := strings.Split(content, "\n")
	for lineIdx, line := range lines {
		if line == "" && lineIdx == len(lines)-1 {
			break // skip trailing newline
		}
		fmt.Fprintf(out, "  %s%4d%s  %s\n", gray, lineIdx+1, reset, line)
	}

	fmt.Fprintf(out, "  %s%s%s\n\n", gray, strings.Repeat("·", 60), reset)
}

// ─────────────────────────────────────────────
//  HELP
// ─────────────────────────────────────────────

func printHelp() {
	fmt.Println("  Usage:")
	fmt.Println("    tama -p <path> [options]")
	fmt.Println()
	fmt.Println("  Required:")
	fmt.Println("    -p <path>       Directory or drive root to scan recursively")
	fmt.Println()
	fmt.Println("  Options:")
	fmt.Println("    -f <filename>   Scan ONLY for this specific filename (custom target mode)")
	fmt.Println("                    e.g: -f .env.production  or  -f config.json")
	fmt.Println("    -o <file>       Save output to a .txt file")
	fmt.Println("    -h              Show this help")
	fmt.Println()
	fmt.Println("  Modes:")
	fmt.Println("    Default         Scans for 80+ known sensitive files (.env, id_rsa, etc.)")
	fmt.Println("    -f mode         Scans entire tree for ONE specific filename you specify")
	fmt.Println()
	fmt.Println("  Examples:")
	fmt.Println("    tama -p /home/user/projects")
	fmt.Println("    tama -p /home -f .env.production")
	fmt.Println("    tama -p /home -f wp-config.php -o found.txt")
	fmt.Println("    tama -p C:\\Users\\hunter -f config.json")
	fmt.Println("    tama -p / -o full_scan.txt")
	fmt.Println()
}

// ─────────────────────────────────────────────
//  ANSI STRIPPER
// ─────────────────────────────────────────────

var ansiRegex = regexp.MustCompile("\x1b\\[[0-9;]*m")

type plainWriter struct {
	f *os.File
}

func (p plainWriter) Write(b []byte) (int, error) {
	clean := ansiRegex.ReplaceAll(b, []byte{})
	_, err := p.f.Write(clean)
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

// ─────────────────────────────────────────────
//  MAIN
// ─────────────────────────────────────────────

func main() {
	banner()

	scanPath := flag.String("p", "", "Path to scan")
	customFile := flag.String("f", "", "Specific filename to search for")
	outputFile := flag.String("o", "", "Save report to file (.txt)")
	flag.Bool("v", false, "Verbose mode (deprecated, now automatically live)") // kept for backward compatibility if user uses -v
	help := flag.Bool("h", false, "Show help")
	flag.Parse()

	if *help || *scanPath == "" {
		printHelp()
		os.Exit(0)
	}

	// Resolve and validate path
	absPath, err := filepath.Abs(*scanPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  %s[!] Invalid path: %v%s\n", red, err, reset)
		os.Exit(1)
	}
	if _, err := os.Stat(absPath); os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "  %s[!] Path does not exist: %s%s\n", red, absPath, reset)
		os.Exit(1)
	}

	// Setup output stream
	var out io.Writer = os.Stdout
	if *outputFile != "" {
		f, err := os.Create(*outputFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  %s[!] Cannot create output file: %v%s\n", red, err, reset)
			os.Exit(1)
		}
		defer f.Close()
		out = io.MultiWriter(os.Stdout, plainWriter{f})
	}

	// Print mode info
	fmt.Fprintln(out)
	fmt.Fprintf(out, "%s%s╔══════════════════════════════════════════════════════════════╗%s\n", bold, cyan, reset)
	fmt.Fprintf(out, "%s%s║                   TAMA — SCAN STARTED                       ║%s\n", bold, cyan, reset)
	fmt.Fprintf(out, "%s%s╚══════════════════════════════════════════════════════════════╝%s\n", bold, cyan, reset)
	fmt.Fprintln(out)

	fmt.Fprintf(out, "  %sScan Path :%s %s\n", bold, reset, absPath)
	if *customFile != "" {
		fmt.Fprintf(out, "  %sMode      :%s Custom file scan (-f)\n", bold, reset)
		fmt.Fprintf(out, "  %sTarget    :%s %s%s%s\n", bold, reset, yellow, *customFile, reset)
	} else {
		fmt.Fprintf(out, "  %sMode      :%s Known sensitive files scan\n", bold, reset)
	}
	fmt.Fprintln(out)

	counter := 0
	startTime := time.Now()

	// Walk
	filepath.WalkDir(absPath, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir // <-- skip entirely
			}
			return nil
		}

		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}

		name := d.Name()
		matched := false

		if *customFile != "" {
			matched = isCustomTarget(name, *customFile)
		} else {
			matched = isKnownTarget(name)
		}

		if !matched {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return nil
		}

		if info.Size() > 5*1024*1024 { // skip files > 5MB
			return nil
		}

		content := readContent(path)
		counter++
		printSingleFile(out, path, name, info.Size(), info.ModTime().Format("2006-01-02 15:04:05"), content, counter)

		return nil
	})

	duration := time.Since(startTime)

	// Display Footer
	if counter == 0 {
		fmt.Fprintf(out, "  %s[✓] No matching files found.%s\n\n", green, reset)
	} else {
		divider := strings.Repeat("─", 66)
		fmt.Fprintf(out, "%s%s%s\n\n", cyan, divider, reset)
		fmt.Fprintf(out, "  %s[✓] Scan complete. %d file(s) found in %s.%s\n\n", green, counter, duration.Round(time.Millisecond), reset)
	}

	if *outputFile != "" {
		fmt.Printf("  %s[✓] Report saved to: %s%s%s\n\n", green, bold, *outputFile, reset)
	}
}
