package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/huh"
	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/clipbait"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/doctor"
	"github.com/vulnix0x4/a-better-antivirus/internal/engine"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/notify"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/report"
	"github.com/vulnix0x4/a-better-antivirus/internal/respond"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

var timeNow = time.Now

// ---- alerts ----

func alertsCmd() *cobra.Command {
	var all bool
	c := &cobra.Command{
		Use:   "alerts",
		Short: "What touched your baits",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			limit := 25
			if all {
				limit = 0
			}
			list, err := alerts.List(limit)
			if err != nil {
				return err
			}
			if len(list) == 0 {
				fmt.Println(ui.Dim.Render("No alerts yet. ") + ui.Hint("Try", "aba test"))
				return nil
			}
			fmt.Println(ui.AlertTable(list, ui.Width()))
			fmt.Println("\n" + ui.Hint("Details:", "aba alerts show <id>") + ui.Dim.Render("  (the last part of the ID is enough)"))
			fmt.Println(ui.Hint("Full reports, in your web browser:", "aba reports") + ui.Dim.Render("  (also: "+report.Where()+")"))
			return nil
		},
	}
	c.Flags().BoolVar(&all, "all", false, "show every alert")
	c.AddCommand(&cobra.Command{
		Use:   "show <id>",
		Short: "Everything about one alert",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			a, err := alerts.Load(args[0])
			if err != nil {
				return err
			}
			setDetails(a) // (--json: the whole alert, as `aba alerts json` prints it)
			fmt.Print(ui.AlertDetail(a))
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use:   "json <id>",
		Short: "Raw alert JSON (for scripts)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			a, err := alerts.Load(args[0])
			if err != nil {
				return err
			}
			setDetails(a)
			b, _ := json.MarshalIndent(a, "", "  ")
			fmt.Println(string(b))
			return nil
		},
	})
	c.AddCommand(alertsDoneCmd())
	return c
}

// ---- release / kill / resume ----

func printReport(rep *respond.Report) {
	for _, l := range rep.Lines {
		fmt.Println(ui.Good.Render(ui.IconOK) + " " + l)
	}
	for _, l := range rep.Errors {
		fmt.Println(ui.Bad.Render(ui.IconBad) + " " + l)
	}
	if len(rep.Lines) == 0 && len(rep.Errors) == 0 {
		fmt.Println(ui.Dim.Render("Nothing to undo: no isolation, frozen processes or blocks are active."))
	}
}

func releaseCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "release [alert-id]",
		Short: "Undo everything: reconnect, unfreeze, unblock",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			id := ""
			if len(args) == 1 {
				a, err := alerts.Load(args[0])
				if err != nil {
					return err
				}
				id = a.ID
			}
			rep, err := respond.Release(id)
			printReport(rep)
			return err
		},
	}
}

func killCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "kill <alert-id>",
		Short: "It's malware: end what an alert froze",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			fmt.Println(ui.Dim.Render("Saving the evidence before ending it…"))
			rep, err := respond.Kill(args[0])
			printReport(rep)
			return err
		},
	}
}

func resumeCmd() *cobra.Command {
	var ignore bool
	c := &cobra.Command{
		Use:   "resume <alert-id>",
		Short: "Let it run again, without trusting it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			a, err := alerts.Load(args[0])
			if err != nil {
				return err
			}
			rep, err := respond.Resume(a.ID)
			printReport(rep)
			if err != nil {
				return err
			}
			if a.Process == nil || a.Process.Image == "" {
				return nil
			}
			if ignore || (!yesMode && ui.IsTTY()) {
				a = withFingerprint(a)
			}
			rule, why := trust.Rule(a)
			if why != "" {
				if ignore {
					fmt.Println(ui.Dim.Render("Not adding a rule: " + why + "."))
				}
				return nil
			}
			if !ignore && !yesMode && ui.IsTTY() {
				huh.NewConfirm().Title("Trust " + a.ExeName() + " from now on?").
					Description(rule.Path + "\n" + trust.Describe(rule, baitNames())).
					Affirmative("Yes").Negative("No").Value(&ignore).WithTheme(theme()).Run()
			}
			if ignore {
				return addIgnore(rule)
			}
			return nil
		},
	}
	c.Flags().BoolVar(&ignore, "ignore", false, "also add an ignore rule for this program")
	return c
}

// trustCmd is the one-click "it's mine" from an alert: undo anything done to
// the program and stop alerting on it. The rule is as narrow as possible (see
// package trust): only the baits it read, pinned to its publisher, its exact
// file if unsigned, or its exact command line if it's a script host.
func trustCmd() *cobra.Command {
	var once bool
	c := &cobra.Command{
		Use:   "trust <alert-id>",
		Short: "It's yours: undo everything, stop alerting about it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			a, err := alerts.Load(args[0])
			if err != nil {
				return err
			}
			if a.Process == nil || a.Process.Image == "" {
				return exitf("alert %s has no program to trust", a.ID)
			}
			rep, err := respond.Resume(a.ID)
			printReport(rep)
			if err != nil {
				return err
			}
			// (The popup and the app said "for good" by trust.ForGood, and pass
			// --once when they said "this once": the same answer here.)
			if trust.ForGood(a) {
				a = withFingerprint(a)
			}
			rule, why := trust.Rule(a)
			if once && why == "" {
				why = "you said to let it run this once"
			}
			if why != "" {
				// Like `aba resume`: what ABA did is undone this once, and
				// nothing is trusted.
				note, said := "you said it was yours (not trusted permanently)", "Unfrozen this once, not trusted permanently: "+why+"."
				switch {
				case a.Verdict.KeepRunning:
					b := alerts.BrowserName(a.ExeName())
					note = "you gave " + b + " its internet back (nothing trusted)"
					said = "Nothing was trusted (" + why + "). " + b + "'s internet is back, the same as `aba resume " + a.ID + "`."
				case a.Verdict.Host:
					note = "let run again by you (nothing trusted)"
					said = "Nothing was trusted (" + why + "). What ABA froze or cut off for this alert runs again, the same as `aba resume " + a.ID + "`."
				}
				alerts.Update(a.ID, func(x *alerts.Alert) { x.Status, x.Note = "resolved", note })
				fmt.Println(ui.Warn.Render(said))
				return nil
			}
			alerts.Update(a.ID, func(x *alerts.Alert) { x.Status, x.Note = "resolved", "you trusted this program" })
			return addIgnore(rule)
		},
	}
	c.Flags().BoolVar(&once, "once", false, "undo what ABA did this once, and trust nothing")
	return c
}

// baitNames maps bait IDs to their display names (best effort).
func baitNames() map[string]string {
	names := map[string]string{}
	if st, err := config.LoadState(); err == nil {
		for id, b := range st.Baits {
			names[id] = b.Name
		}
	}
	return names
}

// addIgnore saves rules. A rule for a program that already has one widens the
// existing rule's baits instead of adding a duplicate.
func addIgnore(rules ...config.IgnoreRule) error {
	cfg, err := mustConfig()
	if err != nil {
		return err
	}
	names := baitNames()
	for _, r := range rules {
		merged := false
		for i, x := range cfg.Ignore {
			if !x.SameProgram(r) {
				continue
			}
			merged = true
			if r.Tricks {
				cfg.Ignore[i].Tricks = true
			}
			switch {
			case len(x.Baits) == 0:
			case len(r.Baits) == 0:
				cfg.Ignore[i].Baits = nil
			default:
				for _, b := range r.Baits {
					if !x.CoversBait(b) {
						cfg.Ignore[i].Baits = append(cfg.Ignore[i].Baits, b)
					}
				}
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " trusting " + r.Path + ui.Dim.Render(" ("+trust.Describe(cfg.Ignore[i], names)+")"))
			break
		}
		if !merged {
			cfg.Ignore = append(cfg.Ignore, r)
			fmt.Println(ui.Good.Render(ui.IconOK) + " trusting " + r.Path + ui.Dim.Render(" ("+trust.Describe(r, names)+")"))
		}
	}
	if err := config.SaveConfig(cfg); err != nil {
		return err
	}
	return install.Reload()
}

// ---- test ----

func testCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "test",
		Short: "Watch it catch a harmless fake stealer",
		Long: "Copies ABA to your Temp folder (where stealers run from) and reads a bait with it.\n" +
			"You'll see the detection, the freeze and the popup. The network is never touched during a test.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			return runTest()
		},
	}
}

// appInstalled: the desktop app is there (the service opens it on a catch,
// where it can run; see service.openApp).
var appInstalled = func() bool {
	fi, err := os.Stat(paths.InstalledApp())
	return err == nil && fi.Mode().IsRegular() && runtime.GOOS == "windows"
}

func runTest() error {
	if s, _ := svcctl.Status(); s != svcctl.Running {
		return exitf("the service isn't running (%s); try `aba doctor --fix`", s)
	}
	st, err := config.LoadState()
	if err != nil {
		return err
	}
	target := ""
	for _, pref := range []string{"desktop-passwords", "documents-passwords", "home-passwords"} {
		if bs := st.Baits[pref]; bs != nil && bs.Status != "retired" && len(bs.Files) > 0 {
			target = bs.Files[0].Path
			break
		}
	}
	if target == "" {
		for _, bs := range st.Baits {
			for _, f := range bs.Files {
				if f.Audit && bs.Status != "retired" {
					target = f.Path
				}
			}
		}
	}
	if target == "" {
		return exitf("no active baits to test with")
	}

	self, _ := os.Executable()
	b, err := os.ReadFile(self)
	if err != nil {
		return err
	}

	baitName := filepath.Base(target)
	for _, bs := range st.Baits {
		for _, f := range bs.Files {
			if strings.EqualFold(f.Path, target) {
				baitName = bs.Name
			}
		}
	}
	fmt.Println()
	fmt.Println(ui.Banner("safe test"))
	fmt.Println()
	fmt.Println(" " + ui.Plain.Render("A harmless copy of ABA in your Temp folder is about to read ") + ui.Bold.Render(baitName) + ui.Plain.Render(","))
	fmt.Println(" " + ui.Plain.Render(words.testNetwork))
	fmt.Println()
	fmt.Println(" " + ui.Good.Render(ui.IconArr) + ui.Dim.Render(" Running the fake stealer…"))
	step("A harmless fake stealer is about to read " + baitName + ".")

	reader, err := startTestReader(b, target)
	if err != nil {
		return err
	}
	defer reader.Close() // (deletes its file through its handle, never by name)
	pid := reader.PID
	tr, _ := json.Marshal(engine.TestRequest{PID: pid, Nonce: strconv.Itoa(int(pid)), Since: time.Now()})
	if err := os.WriteFile(paths.TestFile(), tr, 0o644); err != nil {
		return err
	}
	step("Waiting for ABA to catch it…")
	start := time.Now()
	var found *alerts.Alert
	for time.Since(start) < 20*time.Second && found == nil {
		time.Sleep(200 * time.Millisecond)
		list, _ := alerts.List(5)
		for _, a := range list {
			if a.Test && a.Process != nil && a.Process.PID == pid {
				found = a
			}
		}
	}
	died := !procinfo.Alive(pid, 0)
	reader.Close()
	if found == nil {
		os.Remove(paths.TestFile())
		fmt.Println()
		if died {
			// Not a miss by ABA: there was nothing to catch.
			fmt.Println(" " + ui.Bad.Bold(true).Render(ui.IconBad) + " " + ui.Plain.Render("The fake stealer ("+reader.As+") stopped before it read anything, so there was nothing to catch."))
			return exitf("test could not run")
		}
		fmt.Println(" " + ui.Bad.Bold(true).Render(ui.IconBad) + " " + ui.Plain.Render("ABA didn't react within 20 seconds."))
		fmt.Println("   " + ui.Hint("Find out why with", "aba doctor") + ui.Dim.Render(", and the log at "+paths.LogFile()))
		return exitf("test failed")
	}
	fmt.Println()
	step("Caught and frozen.")
	setDetails(map[string]any{"alertId": found.ID, "latencyMs": found.LatencyMS, "instant": found.Instant})
	phone := ""
	if sec, err := config.LoadSecrets(); err == nil && sec.Phone.Enabled() {
		phone = sec.Phone.Kind
	}
	fmt.Print(renderTestResult(found, phone))
	return nil
}

// signedByMicrosoftCmd: `aba signed-by-microsoft <file>` exits 0 only if
// file is code-signed by Microsoft, with a chain to one of Microsoft's own
// roots and not revoked (provenance.VerifyMicrosoft). ABA-Setup.exe runs it
// (with the aba.exe it has just installed) on the WebView2 installer it
// downloads, before it starts that installer as administrator.
func signedByMicrosoftCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "signed-by-microsoft <file>",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := provenance.VerifyMicrosoft(args[0]); err != nil {
				return fmt.Errorf("%s isn't signed by Microsoft: %w", args[0], err)
			}
			fmt.Println("signed by Microsoft")
			return nil
		},
	}
}

func testReaderCmd() *cobra.Command {
	var beacon, do, send string
	c := &cobra.Command{
		Use:    "test-reader <path>...",
		Hidden: true,
		Args:   cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			// --beacon: an address to keep in memory, the way a stealer keeps
			// where it sends (for the end-to-end test of the autopsy).
			held := []byte(beacon)
			time.Sleep(700 * time.Millisecond) // let `aba test` register our PID
			for i, p := range args {
				if i > 0 {
					time.Sleep(300 * time.Millisecond)
				}
				if i == 1 && send != "" {
					// --send: what a stealer does with what it read, after
					// the first file and before the next (the bait).
					cl := &http.Client{Timeout: 10 * time.Second}
					if r, err := cl.Post(send, "text/plain", strings.NewReader("aba end-to-end test")); err == nil {
						r.Body.Close()
					}
				}
				switch do {
				case "overwrite":
					// What ransomware does: open it to write, not to read,
					// and write over the start of it.
					if f, err := os.OpenFile(p, os.O_WRONLY, 0); err == nil {
						f.Write([]byte("XXXXXXXXXXXXXXXX"))
						f.Close()
					}
				case "delete":
					os.Remove(p)
				default:
					f, err := os.Open(p)
					if err == nil {
						buf := make([]byte, 512)
						f.Read(buf)
						f.Close()
					}
				}
			}
			time.Sleep(60 * time.Second) // stay alive so the freeze is real; ABA kills us
			runtime.KeepAlive(held)
			return nil
		},
	}
	c.Flags().StringVar(&beacon, "beacon", "", "")
	c.Flags().StringVar(&send, "send", "", "")
	// --do overwrite|delete: act like ransomware or a wiper on the files
	// instead of reading them (for the end-to-end tests).
	c.Flags().StringVar(&do, "do", "", "")
	return c
}

// ---- doctor ----

func doctorCmd() *cobra.Command {
	var fix bool
	c := &cobra.Command{
		Use:   "doctor",
		Short: "Check that everything is armed (--fix repairs)",
		RunE: func(cmd *cobra.Command, args []string) error {
			// Checking the baits means knowing where they are: admin only.
			if err := requireAdmin(); err != nil {
				return err
			}
			fixed := []string{}
			if fix {
				for _, d := range doctor.Fix() {
					fixed = append(fixed, d)
					fmt.Println(ui.Good.Render(ui.IconOK) + " " + d)
				}
				svcctl.Send(svcctl.CheckNow)
				fmt.Println()
			}
			fmt.Println(ui.Banner("doctor"))
			fmt.Println()
			fixes := 0
			results := doctor.Run()
			setDetails(doctorDetails(fix, fixed, results))
			for _, r := range results {
				var icon string
				switch r.Level {
				case doctor.OK:
					icon = ui.Good.Render(ui.IconOK)
				case doctor.Note:
					icon = ui.Info.Render("i")
				case doctor.Warning:
					icon = ui.Warn.Render(ui.IconWarn)
				default:
					icon = ui.Bad.Render(ui.IconBad)
				}
				fmt.Printf(" %s %-17s %s\n", icon, r.Name, r.Detail)
				if r.Fix != "" && r.Level >= doctor.Warning {
					fmt.Println("   " + strings.Repeat(" ", 17) + " " + ui.Hint("→", r.Fix))
					fixes++
				}
			}
			return nil
		},
	}
	c.Flags().BoolVar(&fix, "fix", false, "repair what can be repaired (admin)")
	return c
}

// ---- learn ----

func learnCmd() *cobra.Command {
	var stop bool
	var extend, days int
	var pick string
	c := &cobra.Command{
		Use:   "learn",
		Short: "Trust several of your apps at once",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			daysSet := cmd.Flags().Changed("days")
			if daysSet && (days < 0 || days > 365) {
				return exitf("--days is 0 (end learning mode) to 365")
			}
			if stop || extend > 0 || daysSet {
				switch {
				case stop || (daysSet && days == 0):
					cfg.LearningUntil = time.Time{}
					fmt.Println(ui.Good.Render(ui.IconOK) + " Learning mode ended. ABA now responds as configured (" + cfg.PresetName() + ").")
				case daysSet:
					cfg.LearningUntil = time.Now().Add(time.Duration(days) * 24 * time.Hour)
					fmt.Println(ui.Good.Render(ui.IconOK) + " Learning mode until " + cfg.LearningUntil.Format("Mon Jan 2 15:04"))
				default:
					base := time.Now()
					if cfg.Learning(base) {
						base = cfg.LearningUntil
					}
					cfg.LearningUntil = base.Add(time.Duration(extend) * 24 * time.Hour)
					fmt.Println(ui.Good.Render(ui.IconOK) + " Learning mode until " + cfg.LearningUntil.Format("Mon Jan 2 15:04"))
				}
				if !cfg.LearningUntil.IsZero() && !cfg.LearningMatters() {
					fmt.Println(ui.Dim.Render("(With " + cfg.PresetName() + " it changes nothing: suspicious programs only raise an alert anyway.)"))
				}
				if err := config.SaveConfig(cfg); err != nil {
					return err
				}
				return install.Reload()
			}

			list, _ := alerts.List(0)
			sugg := trust.Suggest(list, cfg.Ignore)
			names := baitNames()
			setDetails(map[string]any{"suggestions": suggestionDetails(sugg, names)})

			if pick != "" {
				byID := map[string]trust.Suggestion{}
				for _, s := range sugg {
					byID[s.ID] = s
				}
				var rules []config.IgnoreRule
				seen := map[string]bool{}
				for _, id := range strings.Split(pick, ",") {
					id = strings.TrimSpace(strings.ToLower(id))
					if id == "" || seen[id] {
						continue
					}
					seen[id] = true
					s, ok := byID[id]
					if !ok {
						return exitf("no program %q to trust (see `aba learn`: it may be trusted already)", id)
					}
					rules = append(rules, s.Rule)
				}
				if len(rules) == 0 {
					return exitf("--trust takes the IDs `aba learn --json` lists")
				}
				return addIgnore(rules...)
			}

			fmt.Println(ui.Banner("learn"))
			fmt.Println()
			if cfg.Learning(time.Now()) {
				fmt.Println(ui.Warn.Render("Learning mode: " + ui.Until(cfg.LearningUntil) + ". Critical threats are stopped; suspicious ones only alert for now."))
			} else {
				fmt.Println(ui.Dim.Render("Learning mode is off. ") + ui.Hint("Turn it back on:", "aba learn --extend 3"))
			}
			fmt.Println()
			if len(sugg) == 0 {
				fmt.Println(ui.Dim.Render("No programs to review: nothing new has touched your baits."))
				return nil
			}
			var opts []huh.Option[int]
			for i, s := range sugg {
				label := fmt.Sprintf("%-9s %3d× %s", s.Tier, s.Count, ui.TruncateMiddle(s.Rule.Path, 70))
				if s.Rule.Signer != "" {
					label += ui.Dim.Render(words.signed + s.Rule.Signer)
				} else {
					label += ui.Bad.Render(words.unsigned)
				}
				label += ui.Fainter.Render("  (" + trust.Describe(s.Rule, names) + ")")
				opts = append(opts, huh.NewOption(label, i).Selected(s.Recommended()))
			}
			if !ui.IsTTY() || yesMode {
				for i, o := range opts {
					fmt.Println("  " + o.Key + ui.Fainter.Render("  ["+sugg[i].ID+"]"))
				}
				fmt.Println("\n" + ui.Hint("Trust some without the list:", "aba learn --trust <id>,<id>"))
				return nil
			}
			var chosen []int
			if err := huh.NewMultiSelect[int]().Title("Ignore which programs from now on?").
				Description(words.learnWarning).
				Options(opts...).Value(&chosen).WithTheme(theme()).Run(); err != nil || len(chosen) == 0 {
				fmt.Println(ui.Dim.Render("No changes."))
				return nil
			}
			if err := requireAdmin(); err != nil {
				return err
			}
			var rules []config.IgnoreRule
			for _, i := range chosen {
				rules = append(rules, sugg[i].Rule)
			}
			return addIgnore(rules...)
		},
	}
	c.Flags().BoolVar(&stop, "stop", false, "end learning mode now")
	c.Flags().IntVar(&extend, "extend", 0, "extend (or restart) learning mode by N days")
	c.Flags().IntVar(&days, "days", 0, "learning mode for N days from now (0 ends it), as setup asks")
	c.Flags().StringVar(&pick, "trust", "", "trust these programs (IDs from `aba learn --json`, comma-separated) without the list")
	return c
}

// ---- ignore ----

func ignoreCmd() *cobra.Command {
	c := &cobra.Command{Use: "ignore", Short: "Programs you trust to touch baits"}
	c.AddCommand(&cobra.Command{
		Use: "list", Short: "Show ignore rules",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			names := baitNames()
			setDetails(map[string]any{"rules": ruleDetails(cfg.Ignore, names)})
			if len(cfg.Ignore) == 0 {
				fmt.Println(ui.Dim.Render(words.noRules))
				return nil
			}
			for i, r := range cfg.Ignore {
				fmt.Printf(" %2d  %s %s %s %s\n", i+1, r.Path, ui.Dim.Render("("+trust.Describe(r, names)+")"), ui.Fainter.Render(r.Note), ui.Fainter.Render("["+r.ID()+"]"))
			}
			return nil
		},
	})
	var signer, note string
	var tricks bool
	add := &cobra.Command{
		Use: "add <path-pattern>", Short: "Ignore a program (globs: * within a folder, ** across folders)",
		Example: words.ignoreExample,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			if why := tricksRuleProblem(args[0], signer, tricks); why != "" {
				return exitf("%s", why)
			}
			return addIgnore(config.IgnoreRule{Path: args[0], Signer: signer, Note: note, Tricks: tricks})
		},
	}
	add.Flags().StringVar(&signer, "signer", "", "also require this code-signing publisher (recommended)")
	add.Flags().StringVar(&note, "note", "", "a note for yourself")
	add.Flags().BoolVar(&tricks, "allow-tricks", false, "also when it reads baits in ways that look like evasion (some backup and security tools do)")
	c.AddCommand(add)
	c.AddCommand(&cobra.Command{
		Use: "remove <number | id>", Short: "Remove an ignore rule (its number or [id] from `ignore list`)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			n, err := strconv.Atoi(args[0])
			if err != nil || len(args[0]) == 12 {
				n = 0
				for i, r := range cfg.Ignore {
					if r.ID() == strings.ToLower(args[0]) {
						n = i + 1
					}
				}
			}
			if n < 1 || n > len(cfg.Ignore) {
				return exitf("no rule %s", args[0])
			}
			r := cfg.Ignore[n-1]
			cfg.Ignore = append(cfg.Ignore[:n-1], cfg.Ignore[n:]...)
			if err := config.SaveConfig(cfg); err != nil {
				return err
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " removed " + r.Path)
			return install.Reload()
		},
	})
	return c
}

// tricksRuleProblem says why a rule may not allow evasion-like reads ("" if
// it may). Such a rule is the one thing that lets a program read baits unseen,
// so it has to name a program nothing else can pass for: one with a publisher,
// or one in a folder only administrators can write to.
func tricksRuleProblem(pattern, signer string, tricks bool) string {
	if !tricks || signer != "" {
		return ""
	}
	if (&classify.Classifier{Env: classify.DefaultEnv()}).UserWritable(pattern) {
		return words.tricks
	}
	return ""
}

// ---- bait ----

func baitCmd() *cobra.Command {
	c := &cobra.Command{Use: "bait", Short: "See, add or remove baits"}
	c.AddCommand(&cobra.Command{
		Use: "list", Short: "Planted baits and their health",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			st, err := config.LoadState()
			if err != nil {
				return err
			}
			var ids []string
			for id := range st.Baits {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				bs := st.Baits[id]
				status := ui.Good.Render(bs.Status)
				switch bs.Status {
				case "retired":
					status = ui.Dim.Render("retired")
				case "error", "missing":
					status = ui.Bad.Render(bs.Status)
				}
				fmt.Printf(" %-20s %-8s %s\n", id, status, bs.Name)
				for _, f := range bs.Files {
					if f.Audit {
						fmt.Println("   " + ui.Fainter.Render(f.Path))
					}
				}
			}
			var waiting []string
			for id := range st.Waiting {
				waiting = append(waiting, id)
			}
			sort.Strings(waiting)
			for _, id := range waiting {
				// Not planted: macOS or Windows didn't let ABA make it yet (baits.Wait).
				fmt.Printf(" %-20s %-8s %s\n", id, ui.Warn.Render("waiting"), st.Waiting[id].Name)
				fmt.Println("   " + ui.Fainter.Render("not planted yet: "+platform.OSName()+" doesn't let ABA make it yet. ABA plants it by itself once it may (`aba doctor` says why)"))
			}
			fmt.Println("\n" + ui.Hint("View one without tripping it:", "aba bait show <id>"))
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "catalog", Short: words.catalogShort,
		RunE: func(cmd *cobra.Command, args []string) error {
			if svcState, _ := svcctl.Status(); svcState != svcctl.NotInstalled {
				if err := requireAdmin(); err != nil { // which ones are planted is admin-only
					return err
				}
			}
			cfg, err := config.LoadConfig()
			u := config.UserInfo{}
			if err == nil {
				u = cfg.User
			} else if u, err = install.CurrentUser(); err != nil {
				return err
			}
			st, _ := config.LoadState()
			ours := map[string]bool{}
			if st != nil {
				for id := range st.Baits {
					ours[id] = true
				}
			}
			for _, cat := range baits.Categories() {
				fmt.Println(ui.Heading(cat))
				for _, a := range baits.Plan(u, ours) {
					if a.Spec.Category != cat {
						continue
					}
					mark := ui.Good.Render(ui.IconOK)
					extra := ui.Dim.Render(a.Spec.Description)
					if ours[a.Spec.ID] {
						mark = ui.Good.Render("●")
					} else if !a.Available {
						mark, extra = ui.Fainter.Render("–"), ui.Fainter.Render(a.Reason)
					}
					fmt.Printf(" %s %-20s %s\n   %s\n", mark, a.Spec.ID, a.Spec.Name, extra)
				}
			}
			fmt.Println("\n" + ui.Dim.Render("● planted  ✓ available  – not suitable here") + "    " + ui.Hint("Change:", "aba configure"))
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "show <id>", Short: "Print a bait's contents without opening (tripping) it", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			st, err := config.LoadState()
			if err != nil {
				return err
			}
			bs := st.Baits[args[0]]
			if bs == nil {
				return exitf("no bait %q (see `aba bait list`)", args[0])
			}
			type shown struct {
				Path   string `json:"path"`
				Size   int64  `json:"size"`
				Text   string `json:"text,omitempty"`
				Binary bool   `json:"binary"`
			}
			var files []shown
			for _, f := range bs.Files {
				files = append(files, shown{Path: f.Path, Size: f.Size, Text: strings.ReplaceAll(f.Text, "\r\n", "\n"), Binary: f.Text == ""})
			}
			setDetails(map[string]any{"id": bs.ID, "name": bs.Name, "files": files})
			for _, f := range bs.Files {
				fmt.Println(ui.Heading(f.Path))
				if f.Text != "" {
					fmt.Println(strings.ReplaceAll(f.Text, "\r\n", "\n"))
				} else {
					fmt.Println(ui.Dim.Render(fmt.Sprintf("(binary, %d bytes)", f.Size)))
				}
			}
			return nil
		},
	})
	var asFile bool
	addBait := &cobra.Command{
		Use: "add <path | catalog id>", Short: "Turn any file into a bait, or switch on one from the catalog",
		Long: "With a path: that file becomes a bait (created with fake passwords if it doesn't exist).\n" +
			"With an ID from `aba bait catalog` (e.g. chrome-profile): that bait is planted.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			if spec, ok := baits.ByID(args[0]); ok && !asFile {
				if err := install.AddCatalogBait(cfg, spec.ID); err != nil {
					return err
				}
				d, err := install.SyncBaits(cfg)
				if err != nil {
					return err
				}
				if st, _ := config.LoadState(); st != nil && st.Waiting[spec.ID] != nil {
					fmt.Println(ui.Warn.Render("!") + " chosen: " + spec.Name + ". " + ui.Dim.Render(d))
					return install.Reload()
				}
				fmt.Println(ui.Good.Render(ui.IconOK) + " planted: " + spec.Name + ". " + ui.Dim.Render(d))
				return install.Reload()
			}
			p, _ := filepath.Abs(args[0])
			// In your own user folder, reached without junctions or links, and
			// if it's there already, yours (baits.CustomPath): checked again
			// whenever ABA plants or puts it back.
			p, err = baits.CustomPath(p, cfg.User)
			if err != nil {
				return exitf("%s can't be a bait: %v", args[0], err)
			}
			id := install.CustomID(p)
			for _, b := range cfg.Baits {
				if b.ID == id {
					return exitf("%s is already a bait", p)
				}
			}
			cfg.Baits = append(cfg.Baits, config.BaitConfig{ID: id, Path: p})
			if err := config.SaveConfig(cfg); err != nil {
				return err
			}
			d, err := install.SyncBaits(cfg)
			if err != nil {
				return err
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " " + p + " is now a bait (" + id + "). " + ui.Dim.Render(d))
			setDetails(map[string]any{"id": id, "path": p})
			return install.Reload()
		},
	}
	addBait.Flags().BoolVar(&asFile, "file", false, "the argument is a file's path, even if it looks like a catalog ID")
	c.AddCommand(addBait)
	c.AddCommand(&cobra.Command{
		Use: "rename", Short: words.renameShort,
		Long: "ABA is open source, so the names it gives baits are no secret: every install picks its own from what file\n" +
			"grabbers look for. This picks again: baits whose name changes are removed and planted under the new one.\n" +
			"Baits you added yourself, and fake profiles inside your browsers, stay where they are.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			d, err := install.RenameBaits(cfg)
			if err != nil {
				return err
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " " + d + ". " + ui.Hint("See them:", "aba bait list"))
			return install.Reload()
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "replant <id>", Short: "Plant a bait again with fresh fake content",
		Long: "Takes the bait away and plants it again under the same name, with new fake passwords, keys and tokens (for\n" +
			"the same fake person). After a catch, the thief has the old ones. Only a bait whose files are all ABA's, as\n" +
			"ABA left them: a file of yours, or one something rewrote since, is never written over.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			d, err := install.ReplantBait(cfg, args[0])
			if rerr := install.Reload(); err == nil {
				err = rerr
			}
			if err != nil {
				return err
			}
			setDetails(map[string]any{"id": args[0]})
			fmt.Println(ui.Good.Render(ui.IconOK) + " " + d)
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "remove <id>", Short: "Remove a bait", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			var keep []config.BaitConfig
			for _, b := range cfg.Baits {
				if b.ID != args[0] {
					keep = append(keep, b)
				}
			}
			if len(keep) == len(cfg.Baits) {
				// Not selected any more, but still planted: an earlier removal
				// couldn't delete it (see plantBaits). Syncing tries again.
				st, _ := config.LoadState()
				if st == nil || st.Baits[args[0]] == nil {
					return exitf("no bait %q", args[0])
				}
			}
			var planted []config.BaitFile // the files ABA made for it, to check afterwards
			if st, _ := config.LoadState(); st != nil && st.Baits[args[0]] != nil {
				for _, f := range st.Baits[args[0]].Files {
					if f.Created {
						planted = append(planted, f)
					}
				}
			}
			cfg.Baits = keep
			if err := config.SaveConfig(cfg); err != nil {
				return err
			}
			_, err = install.SyncBaits(cfg)
			// The service re-reads the baits either way: anything the sync did
			// change, it has to know about.
			if rerr := install.Reload(); err == nil {
				err = rerr
			}
			if err != nil {
				return err
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " removed " + args[0])
			// ABA only deletes a file it made if it's still exactly as it left it
			// (else a real app may have moved in): say so when one stays.
			for _, f := range planted {
				fi, err := os.Stat(f.Path)
				if err != nil {
					continue
				}
				why := "it's still there"
				if fi.Size() != f.Size || !fi.ModTime().Equal(f.ModTime) {
					why = fmt.Sprintf("it changed after ABA made it, so it may be something else's now (%d bytes, written %s; ABA's was %d bytes, written %s)",
						fi.Size(), fi.ModTime().UTC().Format(time.RFC3339Nano), f.Size, f.ModTime.UTC().Format(time.RFC3339Nano))
				}
				fmt.Println(" " + ui.Warn.Render("!") + " " + ui.Plain.Render("left "+f.Path+" in place: "+why+". Delete it yourself if it's not yours."))
			}
			return nil
		},
	})
	return c
}

// ---- phone ----

func phoneCmd() *cobra.Command {
	c := &cobra.Command{Use: "phone", Short: "Phone alerts: test, set up, switch off"}
	c.AddCommand(phoneSetCmd(), phoneOffCmd(), phoneTierCmd(), phoneWeeklyCmd())
	c.AddCommand(&cobra.Command{
		Use: "test", Short: "Send a test alert to your phone",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			sec, err := config.LoadSecrets()
			if err != nil {
				return err
			}
			if !sec.Phone.Enabled() {
				return exitf("phone alerts are off; set them up with `aba configure`")
			}
			st, _ := config.LoadState()
			var cache map[string][]string
			if st != nil {
				cache = st.DialCache
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			err = notify.NewSender(sec.Phone, notify.NewDialCache(cache)).Send(ctx, notify.Message{
				Title: "A Better Antivirus test alert", Body: "If you can read this, phone alerts work.", Priority: 3})
			if err != nil {
				return err
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " Sent via " + sec.Phone.Describe())
			return nil
		},
	})
	return c
}

// ---- notify (runs in the user's session, started by the service) ----

func notifyCmd() *cobra.Command {
	var demo bool
	c := &cobra.Command{
		Use: "notify <alert-id>", Hidden: true, Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if demo {
				// Preview the alert UI with fake data; the buttons do nothing.
				a := demoAlert()
				notify.Toast("ABA: "+a.Title, a.Summary)
				notify.ShowPopup(a, "")
				return nil
			}
			// Started by the service, the alert arrives on standard input (ABA's
			// alert files are for administrators only; this runs as you). Given an
			// ID instead, it's read from the files: that takes admin rights.
			var env notify.Envelope
			if len(args) == 1 {
				a, err := alerts.Load(args[0])
				if err != nil {
					return err
				}
				env.Alert = a
			} else {
				b, err := io.ReadAll(io.LimitReader(os.Stdin, 4<<20))
				if err != nil || json.Unmarshal(b, &env) != nil || (env.Alert == nil && !env.LearningEnded && !env.AppArrived) {
					return exitf("usage: aba notify <alert-id>")
				}
			}
			if env.AppArrived {
				notify.Note(notify.AppArrivedTitle, notify.AppArrivedBody())
				time.Sleep(3 * time.Second) // let the toast process start before we exit
				return nil
			}
			if env.LearningEnded {
				body := "From now on suspicious programs get the full response, not just critical ones."
				if env.Trusted > 0 {
					body += fmt.Sprintf(" %d program(s) you trusted stay allowed.", env.Trusted)
				}
				body += " Caught something of yours? Click \"It's mine\" on the alert."
				notify.Toast("ABA: learning mode is over", body)
				time.Sleep(3 * time.Second)
				return nil
			}
			a := env.Alert
			if env.ToastOnly {
				notify.Toast(a.Title, a.Summary)
				time.Sleep(3 * time.Second) // let the toast process start before we exit
				return nil
			}
			if env.Autopsy && a.Autopsy != nil {
				title := "ABA: what " + a.ExeName() + " had already opened"
				if a.Autopsy.Sent == alerts.SentNothing {
					title = "ABA: " + a.ExeName() + " was stopped before it sent anything"
				}
				notify.Toast(title, a.Autopsy.Headline)
				notify.ShowAutopsy(a)
				return nil
			}
			notify.Toast("ABA: "+a.Title, a.Summary)
			// Info is just noted. Everything else (learning alerts included) gets
			// the popup, so marking an app as yours is one click.
			quiet := !a.Test && a.Tier == config.TierInfo
			if quiet {
				time.Sleep(3 * time.Second) // let the toast process start before we exit
				return nil
			}
			cli := paths.InstalledCLI()
			if _, err := os.Stat(cli); err != nil {
				cli, _ = os.Executable()
			}
			notify.ShowPopup(a, cli)
			return nil
		},
	}
	c.Flags().BoolVar(&demo, "demo", false, "show a sample alert (nothing is installed or changed)")
	return c
}

func demoAlert() *alerts.Alert {
	a := &alerts.Alert{
		ID: "DEMO", Time: time.Now(), Kind: alerts.KindRead, Tier: config.TierCritical,
		Title:   words.demoTitle,
		Summary: words.demoSummary,
		Baits:   []alerts.BaitHit{{Name: "passwords.txt on the Desktop", Path: words.demoBait, Access: "read", Time: time.Now()}},
		Process: &alerts.Process{PID: 4242, Image: words.demoImage},
	}
	a.AddAction(config.ActionFreeze, nil, "1 process(es) frozen")
	a.AddAction(config.ActionBlockProgram, nil, "")
	return a
}

// ---- instant freeze ----

// ---- preset ----

// presetCmd sets the protection level (what `aba configure` asks first),
// without questions.
func presetCmd() *cobra.Command {
	var warnActs, critActs string
	c := &cobra.Command{
		Use:   "preset [alert|balanced|strict|custom]",
		Short: "How ABA responds when something takes a bait",
		Long: "alert, balanced or strict; or custom with your own actions for suspicious (--warn) and critical\n" +
			"(--critical) readers, comma-separated, from: freeze, block-program, kill, isolate, disable-adapters.\n" +
			"Every reader is alerted on either way; an empty list means only that.",
		Example: "  aba preset balanced\n  aba preset custom --warn block-program --critical freeze,block-program,kill",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			if len(args) == 0 {
				fmt.Println("The protection level is " + ui.Bold.Render(cfg.PresetName()) + ".")
				for _, p := range config.Presets {
					fmt.Printf("  %-9s %s\n", p.ID, ui.Dim.Render(p.Description))
				}
				fmt.Println(ui.Hint("Change:", "aba preset alert|balanced|strict"))
				return nil
			}
			id := strings.ToLower(args[0])
			custom := cmd.Flags().Changed("warn") || cmd.Flags().Changed("critical")
			if id == "custom" {
				if !custom {
					return exitf("say what happens: `aba preset custom --warn <actions> --critical <actions>`")
				}
				warn, err := parseActions(warnActs)
				if err != nil {
					return exitf("--warn: %v", err)
				}
				crit, err := parseActions(critActs)
				if err != nil {
					return exitf("--critical: %v", err)
				}
				cfg.Preset = "custom"
				cfg.Responses = map[config.Tier][]config.Action{}
				if len(warn) > 0 {
					cfg.Responses[config.TierWarn] = warn
				}
				if len(crit) > 0 {
					cfg.Responses[config.TierCritical] = crit
				}
			} else if custom {
				return exitf("--warn and --critical go with `aba preset custom`")
			} else if err := cfg.ApplyPreset(id); err != nil {
				return exitf("use `aba preset alert`, `balanced`, `strict` or `custom`")
			}
			if err := config.SaveConfig(cfg); err != nil {
				return err
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " Protection level: " + cfg.PresetName() + ui.Dim.Render(" ("+responseLine(cfg)+")"))
			return install.Reload()
		},
	}
	c.Flags().StringVar(&warnActs, "warn", "", "custom: actions for suspicious readers, comma-separated")
	c.Flags().StringVar(&critActs, "critical", "", "custom: actions for critical readers, comma-separated")
	return c
}

func instantCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "instant [on|off]",
		Short: "Freeze readers the moment they open a bait",
		Long:  words.instantLong,
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			if len(args) == 0 {
				state := ui.Bad.Render("off")
				if cfg.InstantFreeze {
					state = ui.Good.Render("on")
				}
				fmt.Println("Instant freeze is " + state + ".  " + ui.Hint("Change:", "aba instant on|off"))
				return nil
			}
			switch strings.ToLower(args[0]) {
			case "on":
				cfg.InstantFreeze = true
			case "off":
				cfg.InstantFreeze = false
			default:
				return exitf("use `aba instant on` or `aba instant off`")
			}
			if err := config.SaveConfig(cfg); err != nil {
				return err
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " Instant freeze " + args[0])
			return install.Reload()
		},
	}
	return c
}

// ---- clipboard bait ----

func clipboardCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "clipboard [on|off|test]",
		Short: "Detect clippers with a fake wallet address on the clipboard",
		Long: "Clippers are malware that swap a crypto wallet address you copied for the attacker's, so\n" +
			"the money you send goes to them. With this on, while nobody is using the PC, ABA now and\n" +
			"then puts a bait wallet address on the clipboard for a few seconds and watches it. If a\n" +
			"program swaps it, that program is a clipper: it's frozen, cut off and you're alerted.\n\n" +
			"Your clipboard is put back right after. The bait never shows up in clipboard history.\n" +
			"It is a real address that ABA made and holds the key to, so a clipper that checks\n" +
			"addresses can't tell it apart, and nothing sent to it would be lost (`aba clipboard key`).\n" +
			"Plain text on the clipboard is saved and put back; while it holds anything else (files,\n" +
			"pictures), no bait.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if runtime.GOOS != "windows" {
				return exitf("the clipboard bait is %s", platform.ErrUnsupported)
			}
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			if len(args) == 0 {
				state := ui.Bad.Render("off")
				if cfg.ClipboardBait {
					state = ui.Good.Render("on")
				}
				fmt.Println("The clipboard bait is " + state + ".  " + ui.Hint("Change:", "aba clipboard on|off"))
				return nil
			}
			switch strings.ToLower(args[0]) {
			case "on":
				cfg.ClipboardBait = true
			case "off":
				cfg.ClipboardBait = false
			default:
				return exitf("use `aba clipboard on` or `aba clipboard off`")
			}
			if err := config.SaveConfig(cfg); err != nil {
				return err
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " Clipboard bait " + strings.ToLower(args[0]))
			return install.Reload()
		},
	}
	c.AddCommand(&cobra.Command{
		Use:   "key <address>",
		Short: "The private key of a bait address, should anything ever be sent to one",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			return clipboardKey(args[0])
		},
	})
	c.AddCommand(&cobra.Command{
		Use:   "test",
		Short: "Watch it catch a harmless fake clipper",
		Long: "Starts a harmless fake clipper from your Temp folder and has ABA put a bait out right away,\n" +
			"instead of waiting until nobody is using the PC. Don't touch the mouse or keyboard for a few\n" +
			"seconds while it runs. Your clipboard is put back afterwards.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			return runClipboardTest()
		},
	})
	return c
}

// clipboardKey is `aba clipboard key <address>`.
func clipboardKey(address string) error {
	c, i, at, ok := clipbait.Lookup(paths.DataDir(), address)
	if !ok {
		return exitf("%s isn't an address ABA put out as a bait", address)
	}
	sec, err := config.LoadSecrets()
	if err != nil {
		return err
	}
	k := clipbait.KeysFromSeed(sec.ClipboardSeed, paths.DataDir(), func(string, ...any) {})
	if k == nil || k.Address(c, i) != address {
		return exitf("ABA put %s out, but its key can't be made again (was ABA reinstalled since?)", address)
	}
	how := map[clipbait.Coin]string{
		clipbait.Bitcoin:       "a Bitcoin wallet: import it as a private key (WIF), legacy address",
		clipbait.BitcoinSegwit: "a Bitcoin wallet: import it as a private key (WIF), native segwit (p2wpkh) address",
		clipbait.Ethereum:      "an Ethereum wallet (MetaMask and the like): import it as a private key",
		clipbait.Tron:          "a Tron wallet (TronLink and the like): import it as a private key",
	}[c]
	setDetails(map[string]any{"address": address, "coin": string(c), "key": k.PrivateText(c, i), "how": "Use it in " + how + ".", "putOut": at})
	fmt.Println()
	fmt.Println(" " + ui.Plain.Render("Bait address ") + ui.Bold.Render(address) + ui.Dim.Render(" ("+string(c)+", put out "+at.Local().Format("2 Jan 2006 15:04")+")"))
	fmt.Println(" " + ui.Plain.Render("Private key  ") + ui.Code.Render(k.PrivateText(c, i)))
	fmt.Println()
	fmt.Println(" " + ui.Dim.Render("To get anything sent to it back, use it in "+how+"."))
	fmt.Println(" " + ui.Dim.Render("Anyone with this key can take what's there: don't share it."))
	return nil
}

// testReason is the verdict of the test alert in a few words.
func testReason(a *alerts.Alert) string {
	r := a.Summary
	if len(a.Verdict.Reasons) > 0 {
		r = a.Verdict.Reasons[0]
	}
	if i := strings.Index(r, " ("); i > 0 {
		if j := strings.Index(r[i:], ")"); j > 0 {
			r = r[:i] + r[i+j+1:]
		}
	}
	return r
}

// renderTestResult is what `aba test` prints once ABA has reacted.
func renderTestResult(found *alerts.Alert, phoneKind string) string {
	var b strings.Builder
	rows := [][3]string{{"", "Caught", ui.TierWord(found.Tier) + ui.Dim.Render(": "+testReason(found))}}
	switch {
	case found.Did(config.ActionFreeze) && found.Instant:
		rows = append(rows, [3]string{"", "Frozen", ui.Good.Bold(true).Render(fmt.Sprintf("%d ms", found.LatencyMS)) + ui.Dim.Render(" after it opened the bait, before it could read a byte")})
	case found.Did(config.ActionFreeze):
		rows = append(rows, [3]string{"", "Frozen", ui.Good.Bold(true).Render(fmt.Sprintf("%d ms", found.LatencyMS)) + ui.Dim.Render(" after the read")})
	default:
		rows = append(rows, [3]string{"x", "Not frozen", ui.Dim.Render("see the alert for why")})
	}
	alert := "popup on your desktop"
	if appInstalled() {
		alert = "the ABA app, on your desktop"
	}
	if phoneKind != "" {
		alert += ", and your phone (" + phoneKind + ")"
	}
	rows = append(rows, [3]string{"", "Alerted", ui.Dim.Render(alert)}, [3]string{"", "Cleaned up", ui.Dim.Render("the fake stealer was killed and deleted")})
	for _, r := range rows {
		mark := ui.Good.Bold(true).Render(ui.IconOK)
		if r[0] == "x" {
			mark = ui.Bad.Bold(true).Render(ui.IconBad)
		}
		fmt.Fprintf(&b, " %s %s %s\n", mark, ui.Plain.Render(fmt.Sprintf("%-11s", r[1])), r[2])
	}
	b.WriteString("\n " + ui.Plain.Render("That's what happens to a real one.") + ui.Dim.Render(" Everything ABA saw: ") + ui.Code.Render("aba alerts show "+found.ID[strings.LastIndex(found.ID, "-")+1:]) + "\n")
	return b.String()
}
