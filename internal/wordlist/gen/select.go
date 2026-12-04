package main

import (
	"sort"
	"strings"
)

// seeds are well known, high value discovery paths. A seed is only used when
// it is present in the source list, so the small list stays a strict subset
// of common.txt. Seeds keep this order at the top of the output.
var seeds = []string{
	"admin", "login", "robots.txt", ".git/HEAD", ".git", ".env", ".htaccess",
	".htpasswd", "sitemap.xml", "api", "wp-admin", "wp-login.php", "wp-content",
	"wp-includes", "wp-json", "administrator", "phpmyadmin", "server-status", "server-info",
	".svn", ".svn/entries", ".DS_Store", "backup", "backups", "config", "console",
	"dashboard", "debug", "admin.php", "index.php", "index.html", "login.php",
	"user", "users", "uploads", "upload", "static", "assets", "images", "img",
	"js", "css", "includes", "include", "test", "tests", "tmp", "temp", "old",
	"new", "dev", "staging", "logs", "log", "private", "secret", "db", "database",
	"sql", "dump", "data", "files", "download", "downloads", "docs", "doc",
	"swagger", "swagger-ui", "swagger.json", "openapi.json", "graphql", "v1", "v2",
	"api/v1", "health", "status", "metrics", "actuator", "actuator/health",
	"actuator/env", "jolokia", "heapdump", "jenkins", "manager", "manager/html",
	"cgi-bin", "web.config", "crossdomain.xml", "phpinfo.php", "info.php",
	"readme", "readme.html", "license.txt", "changelog", "install", "setup",
	"register", "signup", "logout", "account", "profile", "search", "home",
	"portal", "panel", "cpanel", "webmail", "mail", "auth", "oauth", "sso",
	"token", "cache", "app", "apps", "bin", "etc", "lib", "src", "vendor",
	"node_modules", "composer.json", "package.json", "docker-compose.yml",
	"Dockerfile", "config.json", "config.php", ".aws", "credentials",
	"WEB-INF", "WEB-INF/web.xml", "META-INF", "server", "services", "service",
	"rest", "soap", "xmlrpc.php", "wsdl", "error", "errors", "help", "support",
	"about", "contact", "media", "public", "adminer", "api-docs", "elmah.axd",
	"trace.axd", ".well-known", "security.txt", ".well-known/security.txt",
}

type candidate struct {
	word  string
	key   string
	score int // lines of the source that use the word as a path segment
	pos   int // first line index
	seed  int // index in seeds, -1 when not a seed
}

// eligible rejects entries that are unlikely to be useful in a quick scan:
// wildcards, query strings, encoded or exotic characters, very long entries
// and anything deeper than two path segments.
func eligible(w string) bool {
	if w == "" || len(w) > 32 {
		return false
	}
	if strings.Count(w, "/") > 1 {
		return false
	}
	if strings.Contains(w, "dirb_random") {
		return false
	}
	for _, r := range w {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '_' || r == '-' || r == '~' || r == '/':
		default:
			return false
		}
	}
	return true
}

func cleanWord(line string) string {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return ""
	}
	if f := strings.Fields(line); len(f) > 0 {
		line = f[0]
	}
	// Leading slashes are dropped like at scan time; trailing slashes are
	// dropped too so "admin/" and "admin" are the same candidate.
	return strings.Trim(line, "/")
}

// rank returns the eligible unique words of the source ordered by:
//  1. seed order (seeds present in the source come first);
//  2. segment popularity, descending: the number of source lines that contain
//     the word as a complete path segment (case-insensitive). "admin" scores
//     for "admin", "admin/login.do", "bea/admin/x"... so generic names that
//     many tools and products use rank first;
//  3. shorter words first;
//  4. first position in the source.
//
// Apart from seeds only single segment words are candidates. Leading and
// trailing slashes are ignored. When a word appears with different case, the
// all-lowercase spelling is preferred.
func rank(lines []string) []candidate {
	seedIdx := make(map[string]int, len(seeds))
	for i, s := range seeds {
		seedIdx[strings.ToLower(s)] = i
	}

	segFreq := map[string]int{}
	for _, l := range lines {
		w := strings.ToLower(cleanWord(l))
		if w == "" {
			continue
		}
		seen := map[string]bool{}
		for _, seg := range strings.Split(w, "/") {
			if seg != "" && !seen[seg] {
				seen[seg] = true
				segFreq[seg]++
			}
		}
	}

	byKey := map[string]*candidate{}
	var order []*candidate
	for i, l := range lines {
		w := cleanWord(l)
		if !eligible(w) {
			continue
		}
		k := strings.ToLower(w)
		seed, isSeed := seedIdx[k]
		if !isSeed && strings.Contains(w, "/") {
			continue
		}
		if c, ok := byKey[k]; ok {
			if w == k {
				c.word = w
			}
			continue
		}
		c := &candidate{word: w, key: k, score: segFreq[k], pos: i, seed: -1}
		if isSeed {
			c.seed = seed
		}
		byKey[k] = c
		order = append(order, c)
	}
	out := make([]candidate, len(order))
	for i, c := range order {
		out[i] = *c
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.seed >= 0) != (b.seed >= 0) {
			return a.seed >= 0
		}
		if a.seed >= 0 {
			return a.seed < b.seed
		}
		if a.score != b.score {
			return a.score > b.score
		}
		if len(a.word) != len(b.word) {
			return len(a.word) < len(b.word)
		}
		return a.pos < b.pos
	})
	return out
}
