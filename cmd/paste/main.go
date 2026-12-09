// Command paste is a small authenticated, encrypted clipboard for moving text and files between devices.
package main

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/banfen321/paste/internal/app"
)

//go:embed all:static
var staticFS embed.FS

// Version is set at build time (-ldflags "-X main.Version=<sha>").
var Version = "dev"

const usage = `usage: paste <command>
  serve                run the server (PASTE_LISTEN, default :8080)
  adduser <name>       create a user; prints a one-time password, the TOTP otpauth URI and recovery codes
  resetuser <name>     new password + new TOTP secret + new recovery codes, drops sessions
  newcodes <user>      replace the user's recovery codes (printed once; the old set stops working)
  deluser <name>       delete a user and their items
  admin <user> [off]   make a user an administrator (or remove the flag; the last admin stays); admins invite new users in the web UI
  listusers
  rekey                re-seal everything with the first key of PASTE_MASTER_KEYS (needs the old key(s) listed after it)
  addtoken <user> <label> [ro]   issue an API/MCP bearer token (shown once); "ro" = read-only
  listtokens <user>
  deltoken <user> <label>
  copydb [file]        copy a SQLite paste.db (default: $PASTE_DATA_DIR/paste.db) into PASTE_DATABASE_URL (empty target only)`

func main() {
	if err := run(os.Args[1:], os.Stdout, app.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer, getenv func(string) string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	cfg, err := app.ConfigFromEnv(getenv)
	if err != nil {
		return err
	}
	cfg.Version = Version
	static, err := fs.Sub(staticFS, "static")
	if err != nil {
		return err
	}
	a, err := app.Open(cfg, static, log.New(os.Stderr, "", log.LstdFlags))
	if err != nil {
		return err
	}
	defer a.Close()

	switch args[0] {
	case "serve":
		addr := getenv("PASTE_LISTEN")
		if addr == "" {
			addr = ":8080"
		}
		return serve(a, addr)
	case "adduser", "resetuser":
		if len(args) != 2 {
			return errors.New(usage)
		}
		var pw, uri string
		if args[0] == "adduser" {
			pw, uri, err = a.AddUser(args[1])
		} else {
			pw, uri, err = a.ResetUser(args[1])
		}
		if err != nil {
			return err
		}
		codes, err := a.NewRecoveryCodes(args[1])
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "user:     %s\npassword: %s\ntotp:     %s\n(add the otpauth URI to an authenticator app; shown once)\n", args[1], pw, uri)
		printCodes(out, codes)
	case "newcodes":
		if len(args) != 2 {
			return errors.New(usage)
		}
		codes, err := a.NewRecoveryCodes(args[1])
		if err != nil {
			return err
		}
		printCodes(out, codes)
	case "admin":
		if len(args) < 2 || len(args) > 3 || (len(args) == 3 && args[2] != "off") {
			return errors.New(usage)
		}
		return a.SetAdmin(args[1], len(args) == 2)
	case "deluser":
		if len(args) != 2 {
			return errors.New(usage)
		}
		return a.DeleteUser(args[1])
	case "rekey":
		res, err := a.Rekey()
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "re-sealed: %d items, %d TOTP secrets; already current: %d; failed: %d\n", res.Items, res.Secrets, res.Current, len(res.Failed))
		for _, f := range res.Failed {
			fmt.Fprintln(out, "  FAILED", f)
		}
		if len(res.Failed) > 0 {
			return errors.New("some values could not be re-sealed; keep the old key configured")
		}
		fmt.Fprintln(out, "done. Recovery codes issued before the rotation still depend on the old key until users issue new codes (paste newcodes <user>).")
	case "copydb":
		if len(args) > 2 {
			return errors.New(usage)
		}
		src := filepath.Join(cfg.DataDir, "paste.db")
		if len(args) == 2 {
			src = args[1]
		}
		counts, err := a.CopyFromSQLite(src)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "copied: %d users, %d items, %d shares, %d sessions, %d API tokens, %d recovery codes\n",
			counts["users"], counts["items"], counts["shares"], counts["sessions"], counts["api_tokens"], counts["recovery_codes"])
		fmt.Fprintln(out, "blobs stay in PASTE_DATA_DIR/blobs; keep that directory and the master key. The SQLite file was not changed.")
	case "listusers":
		names, err := a.ListUsers()
		for _, n := range names {
			fmt.Fprintln(out, n)
		}
		return err
	case "addtoken":
		if len(args) != 3 && !(len(args) == 4 && args[3] == "ro") {
			return errors.New(usage)
		}
		tok, err := a.AddToken(args[1], args[2], len(args) == 4)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "token: %s\n(use as 'Authorization: Bearer <token>' for /api/* and /mcp; shown once)\n", tok)
	case "listtokens":
		if len(args) != 2 {
			return errors.New(usage)
		}
		toks, err := a.ListTokens(args[1])
		for _, t := range toks {
			mode := "rw"
			if t.ReadOnly {
				mode = "ro"
			}
			fmt.Fprintf(out, "%s\t%s\tcreated=%s\tlast_used=%s\n", t.Label, mode,
				time.Unix(t.Created, 0).UTC().Format(time.RFC3339), lastUsed(t.LastUsed))
		}
		return err
	case "deltoken":
		if len(args) != 3 {
			return errors.New(usage)
		}
		return a.DeleteToken(args[1], args[2])
	default:
		return errors.New(usage)
	}
	return nil
}

func printCodes(out io.Writer, codes []string) {
	fmt.Fprintln(out, "recovery codes (each works once; password recovery needs one code plus a TOTP code or a second code; shown once):")
	for _, c := range codes {
		fmt.Fprintln(out, "  "+c)
	}
}

func lastUsed(ts int64) string {
	if ts == 0 {
		return "never"
	}
	return time.Unix(ts, 0).UTC().Format(time.RFC3339)
}

func serve(a *app.App, addr string) error {
	stop := make(chan struct{})
	go a.Janitor(stop, time.Minute)
	srv := &http.Server{
		Addr: addr, Handler: a.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		// No overall Read/WriteTimeout: multi-hundred-MB transfers on slow links must finish.
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	close(stop)
	sc, c2 := context.WithTimeout(context.Background(), 20*time.Second)
	defer c2()
	return srv.Shutdown(sc)
}
