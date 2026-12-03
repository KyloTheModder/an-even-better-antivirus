package ui

import (
	"errors"
	"fmt"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"net/mail"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/charmbracelet/huh"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/minertrap"
	"github.com/vulnix0x4/a-better-antivirus/internal/netshield"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/undo"
)

// TrapsAvailable says which traps setup offers: the clipboard bait and the
// miner trap, where they work. (The previews show the Windows screens from
// any system.)
// NetShieldAvailable reports whether NetShield works here (a variable for
// the previews, like TrapsAvailable).
var NetShieldAvailable = func() bool { return netshield.Supported() }

// UndoAvailable reports whether ransomware undo works here.
var UndoAvailable = func() bool { return undo.Sys().Supported() == nil }

var TrapsAvailable = func() (clipboard, miners bool) {
	return install.ClipboardBaitSupported(), minertrap.Supported()
}

// The two traps' questions, in the words of the setup program too
// (installer/aba.iss).
const (
	clippersTitle = "Detect clippers?"
	clippersWhy   = "Clippers swap a crypto wallet address you copy for the attacker's. When you're away from your PC, ABA puts a fake address on the clipboard and freezes any program that swaps it. Your clipboard is put back."
	shieldTitle   = "Block harmful sites with NetShield?"
	shieldWhy     = "For every app on this " + platform.PC + ", NetShield blocks the sites on the lists you tick (public lists, updated daily). Space ticks a list; none ticked keeps it off. If ABA ever stops, your internet works as before."
	minersTitle   = "Detect hidden crypto miners?"
	minersWhy     = "Hidden crypto miners use your " + platform.PC + " to make money for someone else. ABA points the known mining pools at a fake one on this " + platform.PC + " and freezes any program that tries to mine there. Turn it off if you mine on purpose."
)

// WizardInput is what the wizard knows before asking.
type WizardInput struct {
	User     config.UserInfo
	Plan     []baits.Availability
	Existing *config.Config  // nil on first install
	Secrets  *config.Secrets // may be empty
	Change   bool            // `aba configure`: start on "Change settings"
}

// Setup modes. A first install offers Recommended (three questions) or
// Customize (everything); a re-run offers Keep (repair/upgrade with the
// current settings) or Customize.
const (
	modeRecommended = "recommended"
	modeCustom      = "custom"
	modeKeep        = "keep"
)

// wizard is the setup form plus what turns its answers into install options.
type wizard struct {
	form    *huh.Form
	finish  func() (install.Options, bool)
	setMode func(mode, phone string) // previews: walk a given path
}

// RunWizard asks everything and returns install options. ok=false if cancelled.
func RunWizard(in WizardInput) (install.Options, bool, error) {
	w := newWizard(in)
	if err := w.form.Run(); err != nil {
		if errors.Is(err, huh.ErrUserAborted) {
			return install.Options{}, false, nil
		}
		return install.Options{}, false, err
	}
	o, ok := w.finish()
	return o, ok, nil
}

// KeepOptions is the "Keep my settings" answer without showing the form:
// what's installed now is repaired or upgraded in place, and nothing is asked
// (`aba install --yes --keep-settings`, which the setup program uses).
func KeepOptions(in WizardInput) install.Options {
	o, _ := newWizard(in).finish()
	if in.Existing != nil {
		// The form would ask an install from before automatic updates existed
		// whether it wants them. Nobody is being asked here, so nothing changes.
		o.AutoUpdate = in.Existing.AutoUpdate
	}
	// The same for the traps and NetShield: what's there stays (nil: as it is).
	o.ClipboardBait, o.MinerTrap, o.NetShield, o.Undo = nil, nil, nil, nil
	return o
}

func newWizard(in WizardInput) *wizard {
	ex := in.Existing
	sec := in.Secrets
	if sec == nil {
		sec = &config.Secrets{}
	}
	o := install.Options{CleanRecent: true, Preset: "balanced", LearningDays: 3, PhoneMinTier: config.TierWarn}
	mode := modeRecommended
	if ex != nil {
		mode = modeKeep
		if in.Change {
			mode = modeCustom
		}
		o.Preset, o.CleanRecent, o.PhoneMinTier, o.KeepLearning, o.LearningDays = ex.Preset, ex.CleanRecent, ex.PhoneMinTier, true, 0
		for _, b := range ex.Baits {
			if b.Path != "" {
				o.CustomBaits = append(o.CustomBaits, b.Path)
			}
		}
	}

	// ---- baits ----
	existing := map[string]bool{}
	if ex != nil {
		for _, b := range ex.Baits {
			existing[b.ID] = true
		}
	}
	formW := min(Width()-2, 96)
	var opts []huh.Option[string]
	var skipped []string
	nameW := 0
	for _, a := range in.Plan {
		if a.Available && len(a.Spec.Name) > nameW {
			nameW = len(a.Spec.Name)
		}
	}
	// One line per bait: name, then its note cut to what fits (border,
	// cursor and tick take 7 columns).
	noteW := formW - 7 - nameW - 2
	for _, a := range in.Plan {
		if !a.Available {
			skipped = append(skipped, a.Spec.Name+" ("+a.Reason+")")
			continue
		}
		pre := a.Spec.Default
		if ex != nil {
			// What you had, plus recommended baits that didn't exist yet when
			// you last went through setup.
			pre = existing[a.Spec.ID] || (a.Spec.Default && a.Spec.Since > ex.Version)
		}
		if pre {
			o.Baits = append(o.Baits, a.Spec.ID)
		}
		note := Fainter.Render(Truncate(a.Spec.Description, noteW))
		if a.Spec.Synced != nil && a.Spec.Synced(in.User) != "" {
			note = Warn.Render("syncs") + Fainter.Render(" · "+Truncate(a.Spec.Synced(in.User), noteW-8))
		} else if a.Spec.Caveat != "" {
			note = Warn.Render("opt-in") + Fainter.Render(" · "+Truncate(a.Spec.Caveat, noteW-9))
		}
		opts = append(opts, huh.NewOption(fmt.Sprintf("%-*s  %s", nameW, a.Spec.Name, note), a.Spec.ID).Selected(pre))
	}
	baitsDesc := "Every one is fake and harmless. The recommended ones are already ticked."
	if len(skipped) > 0 {
		baitsDesc += "\n" + Fainter.Render("Left out so fake data never gets in the way of your real apps: "+strings.Join(skipped, ", ")+".")
	}

	// Baits in folders that sync to a cloud: the recommended setup asks once
	// whether to plant them there too (yes by default).
	syncNote, syncIDs := baits.SyncNote(in.Plan, in.User, o.Baits)
	plantSynced := true

	// ---- response ----
	var presetOpts []huh.Option[string]
	optW := 0
	for _, p := range config.Presets {
		optW = max(optW, len(p.Name))
	}
	for _, p := range config.Presets {
		presetOpts = append(presetOpts, huh.NewOption(fmt.Sprintf("%-*s  ", optW, p.Name)+Fainter.Render(presetShort(p.ID)), p.ID))
	}
	presetOpts = append(presetOpts, huh.NewOption(fmt.Sprintf("%-*s  ", optW, "Custom")+Fainter.Render(presetShort("custom")), "custom"))
	var warnActs, critActs []string
	if ex != nil && ex.Preset == "custom" {
		for _, a := range ex.Responses[config.TierWarn] {
			warnActs = append(warnActs, string(a))
		}
		for _, a := range ex.Responses[config.TierCritical] {
			critActs = append(critActs, string(a))
		}
	} else {
		critActs = []string{string(config.ActionFreeze), string(config.ActionBlockProgram)}
	}
	actionOpts := func() []huh.Option[string] {
		var out []huh.Option[string]
		for _, a := range config.AllActions {
			out = append(out, huh.NewOption(a.Describe(), string(a)))
		}
		return out
	}

	learning := strconv.Itoa(o.LearningDays)
	learnOpts := []huh.Option[string]{
		huh.NewOption("3 days "+Fainter.Render("recommended"), "3"),
		huh.NewOption("7 days", "7"),
		huh.NewOption("No, respond fully right away", "0"),
	}
	if ex != nil {
		learnOpts = append([]huh.Option[string]{huh.NewOption("Keep the current setting", "keep")}, learnOpts...)
		learning = "keep"
	}

	// ---- phone ----
	p := sec.Phone
	phoneKind := p.Kind
	ntfyServer, ntfyTopic, ntfyToken := p.Ntfy.Server, p.Ntfy.Topic, p.Ntfy.Token
	if ntfyServer == "" {
		ntfyServer = "https://ntfy.sh"
	}
	if ntfyTopic == "" {
		ntfyTopic = "aba-" + strings.ToLower(randomWord())
	}
	poApp, poUser := p.Pushover.AppToken, p.Pushover.UserKey
	webhook := p.Discord.WebhookURL
	em := p.Email
	emPort := "587"
	if em.Port != 0 {
		emPort = strconv.Itoa(em.Port)
	}
	minTier := string(o.PhoneMinTier)

	// ---- extras ----
	canaryOn := sec.Canary.Email != ""
	canaryEmail := sec.Canary.Email
	cleanRecent := o.CleanRecent
	// Configs from before auto-update existed haven't chosen yet: suggest on.
	updateUnasked := ex != nil && ex.Version < 2
	autoUpdate := ex == nil || updateUnasked || ex.AutoUpdate
	// The traps: recommended, so suggested on, except to an install that
	// already chose (from config version 5, setup asks).
	clipOK, minerOK := TrapsAvailable()
	trapsUnasked := ex != nil && ex.Version < config.TrapsAskedSince
	catchClippers := ex == nil || trapsUnasked || ex.ClipboardBait
	catchMiners := ex == nil || trapsUnasked || ex.MinerTrap
	var trapFields []huh.Field
	if clipOK {
		trapFields = append(trapFields, huh.NewConfirm().Title(clippersTitle).
			Description(Good.Render("Recommended.")+" "+clippersWhy).
			Affirmative("Yes, detect them").Negative("No").Value(&catchClippers))
	}
	if minerOK {
		trapFields = append(trapFields, huh.NewConfirm().Title(minersTitle).
			Description(Good.Render("Recommended, unless you mine crypto on this "+platform.PC+" yourself.")+" "+minersWhy).
			Affirmative("Yes, detect them").Negative("No").Value(&catchMiners))
	}
	trapsAsked := func() bool { return len(trapFields) > 0 && (mode != modeKeep || trapsUnasked) }
	// NetShield: the default lists suggested to a new install and to one
	// that was never asked; otherwise what it has.
	shieldOK := NetShieldAvailable()
	shieldUnasked := ex != nil && ex.Version < config.NetShieldAskedSince
	shieldCats := netshield.DefaultCategories()
	if ex != nil && !shieldUnasked {
		shieldCats = []string{}
		if ex.NetShield.On {
			shieldCats = netshield.NormalizeCategories(ex.NetShield.Categories)
		}
	}
	var shieldOpts []huh.Option[string]
	for _, c := range netshield.Categories {
		label := c.Label
		if c.Recommended {
			label += Fainter.Render("  recommended")
		}
		if c.Warn != "" {
			label += Fainter.Render("  " + c.Warn)
		}
		shieldOpts = append(shieldOpts, huh.NewOption(label, c.ID).Selected(slices.Contains(shieldCats, c.ID)))
	}
	shieldAsked := func() bool { return shieldOK && (mode != modeKeep || shieldUnasked) }
	shieldField := huh.NewMultiSelect[string]().Title(shieldTitle).Description(shieldWhy).Options(shieldOpts...).Value(&shieldCats).Height(len(shieldOpts) + 4)
	// Ransomware undo isn't asked: it uses disk space, so it's turned on
	// with `aba undo on` (or the app's Settings › Undo), never offered here
	// (owner decision 2026-12-01). The review only says how it is.
	undoOK := UndoAvailable()
	undoNow := ex != nil && ex.Undo.On
	trapGroup := trapFields
	if len(trapGroup) == 0 {
		trapGroup = []huh.Field{huh.NewNote()} // never shown: a group can't be empty
	}
	confirm := true

	custom := func() bool { return mode == modeCustom }
	notEmpty := func(s string) error {
		if strings.TrimSpace(s) == "" {
			return errors.New("required")
		}
		return nil
	}

	// ---- the intro ----
	var intro *huh.Note
	var modeSel *huh.Select[string]
	if ex == nil {
		intro = huh.NewNote().Title("Let's set up your tripwires").Description(noteText(
			"ABA plants fake passwords, wallets and app data around your " + platform.PC + ". Nothing legitimate ever reads them, so when something does, ABA freezes it, cuts its internet and tells you, before your real data leaves.\n\n" +
				Dim.Render("Protecting ") + Plain.Render(in.User.Name) + Dim.Render("  ·  "+in.User.Profile)))
		modeSel = huh.NewSelect[string]().Title("How would you like to set it up?").Options(
			huh.NewOption("Recommended  "+Fainter.Render(fmt.Sprintf("%d baits · Balanced response · a few quick questions", len(o.Baits))), modeRecommended),
			huh.NewOption("Customize    "+Fainter.Render("pick baits, response, phone alerts and extras"), modeCustom),
		).Value(&mode)
	} else {
		intro = huh.NewNote().Title("Change your setup").Description(noteText(
			"A Better Antivirus is already installed for " + Plain.Render(in.User.Name) + ".\n" +
				Dim.Render("Your alerts, trusted programs and planted baits are kept either way.")))
		modeSel = huh.NewSelect[string]().Title("What would you like to do?").Options(
			huh.NewOption("Keep my settings  "+Fainter.Render("repair or upgrade the install, change nothing"), modeKeep),
			huh.NewOption("Change settings   "+Fainter.Render("baits, response, phone alerts, extras"), modeCustom),
		).Value(&mode)
	}

	form := huh.NewForm(
		huh.NewGroup(intro, modeSel),

		huh.NewGroup(
			huh.NewConfirm().Title("Plant decoys in the folders that sync to the cloud too?").Description(syncNote).
				Affirmative("Yes, plant them").Negative("No, leave those folders out").Value(&plantSynced),
		).WithHideFunc(func() bool { return mode != modeRecommended || syncNote == "" }),

		huh.NewGroup(
			huh.NewMultiSelect[string]().Title("Which baits should ABA plant?").Description(baitsDesc).
				Options(opts...).Height(min(len(opts)+2, 14)).Value(&o.Baits).
				Validate(func(v []string) error {
					if len(v) == 0 {
						return errors.New("pick at least one bait")
					}
					return nil
				}),
		).WithHideFunc(func() bool { return !custom() }),

		huh.NewGroup(
			huh.NewSelect[string]().Title("What should happen when something takes the bait?").
				DescriptionFunc(func() string { return presetDetail(o.Preset) }, &o.Preset).
				Options(presetOpts...).Value(&o.Preset),
		).WithHideFunc(func() bool { return !custom() }),

		huh.NewGroup(
			huh.NewMultiSelect[string]().Title("For SUSPICIOUS readers").Description("Signed apps in user folders, scripting runtimes, Windows programs.").Options(actionOpts()...).Value(&warnActs),
			huh.NewMultiSelect[string]().Title("For CRITICAL readers").Description("Unsigned programs in Temp/AppData/Downloads, script hosts, anything that sweeps several apps' data.").Options(actionOpts()...).Value(&critActs),
		).WithHideFunc(func() bool { return !custom() || o.Preset != "custom" }),

		huh.NewGroup(
			huh.NewSelect[string]().Title("Start in learning mode?").
				Description("Critical threats are stopped either way. Learning mode only holds back the response to merely suspicious programs for a few days, so your own apps just raise an alert you can answer with one click: \"It's mine\".").
				Options(learnOpts...).Value(&learning),
		).WithHideFunc(func() bool { return !custom() || !warnResponds(o.Preset, warnActs) }),

		huh.NewGroup(
			huh.NewSelect[string]().Title("Get alerts on your phone too?").
				Description("They reach you when you're away, and still get out while the "+platform.PC+" is isolated.").
				Options(
					huh.NewOption("Not now", ""),
					huh.NewOption("ntfy      "+Fainter.Render("free app, no account: the easiest"), "ntfy"),
					huh.NewOption("Discord   "+Fainter.Render("a webhook into your server"), "discord"),
					huh.NewOption("Pushover  "+Fainter.Render("if you already use it"), "pushover"),
					huh.NewOption("Email     "+Fainter.Render("through your mail provider's SMTP"), "email"),
				).Value(&phoneKind),
		).WithHideFunc(func() bool { return mode == modeKeep }),

		huh.NewGroup(
			huh.NewNote().Title("Phone alerts with ntfy").Description(noteText(
				Good.Render("1")+"  Install the free "+Plain.Render("ntfy")+" app from the App Store or Google Play.\n"+
					Good.Render("2")+"  Tap "+Plain.Render("+")+" and subscribe to the topic below.\n"+
					Good.Render("3")+"  That's it. Setup ends by sending a test, so you'll know it works.")),
			huh.NewInput().Title("Topic").Description("Anyone who knows it can read your alerts, so keep it hard to guess.").Value(&ntfyTopic).Validate(notEmpty),
			huh.NewInput().Title("Server").Value(&ntfyServer).Validate(func(v string) error { return config.CheckNtfyServer(strings.TrimSuffix(strings.TrimSpace(v), "/")) }),
			huh.NewInput().Title("Access token").Description("Only for protected topics on your own server.").EchoMode(huh.EchoModePassword).Value(&ntfyToken),
		).WithHideFunc(func() bool { return mode == modeKeep || phoneKind != "ntfy" }),
		huh.NewGroup(
			huh.NewInput().Title("Discord webhook URL").Description("Server Settings › Integrations › Webhooks › New Webhook › Copy Webhook URL").EchoMode(huh.EchoModePassword).Value(&webhook).Validate(validURL),
		).WithHideFunc(func() bool { return mode == modeKeep || phoneKind != "discord" }),
		huh.NewGroup(
			huh.NewInput().Title("Pushover application token").EchoMode(huh.EchoModePassword).Value(&poApp).Validate(notEmpty),
			huh.NewInput().Title("Pushover user key").EchoMode(huh.EchoModePassword).Value(&poUser).Validate(notEmpty),
		).WithHideFunc(func() bool { return mode == modeKeep || phoneKind != "pushover" }),
		huh.NewGroup(
			huh.NewInput().Title("SMTP server").Placeholder("smtp.gmail.com").Value(&em.Host).Validate(notEmpty),
			huh.NewInput().Title("Port").Description("587 = STARTTLS, 465 = TLS").Value(&emPort).Validate(func(s string) error {
				if _, err := strconv.Atoi(s); err != nil {
					return errors.New("a number")
				}
				return nil
			}),
			huh.NewInput().Title("Username").Value(&em.Username),
			huh.NewInput().Title("Password").Description("For Gmail and Outlook, an app password.").EchoMode(huh.EchoModePassword).Value(&em.Password),
			huh.NewInput().Title("Send alerts to").Value(&em.To).Validate(validEmail),
		).WithHideFunc(func() bool { return mode == modeKeep || phoneKind != "email" }),
		huh.NewGroup(
			huh.NewSelect[string]().Title("Which alerts should reach your phone?").Options(
				huh.NewOption("Suspicious and critical "+Fainter.Render("recommended"), string(config.TierWarn)),
				huh.NewOption("Critical only", string(config.TierCritical)),
				huh.NewOption("Everything this "+platform.PC+" shows you", string(config.TierInfo)),
			).Value(&minTier),
		).WithHideFunc(func() bool { return !custom() || phoneKind == "" }),

		huh.NewGroup(trapGroup...).WithHideFunc(func() bool { return !trapsAsked() }),
		huh.NewGroup(shieldField).WithHideFunc(func() bool { return !shieldAsked() }),

		huh.NewGroup(
			huh.NewConfirm().Title("Add canary tokens?").
				Description("ABA hides fake AWS keys and a tracking link inside your baits, made with the free canarytokens.org service. If a stealer gets away with your files and USES them later, you get an email, even if this "+platform.PC+" never got the chance to warn you.\n"+
					Fainter.Render("Your email address is shared with canarytokens.org.")).
				Affirmative("Yes").Negative("No").Value(&canaryOn),
		).WithHideFunc(func() bool { return !custom() }),
		huh.NewGroup(
			huh.NewInput().Title("Email for canary alerts").Value(&canaryEmail).Validate(validEmail),
		).WithHideFunc(func() bool { return !custom() || !canaryOn }),
		huh.NewGroup(
			huh.NewConfirm().Title("Keep baits out of your Recent files?").
				Description("If you open a bait yourself, Windows lists it under Recent files, and apps like Copilot then read it. ABA removes those shortcuts automatically.").
				Affirmative("Yes").Negative("No").Value(&cleanRecent),
		).WithHideFunc(func() bool { return !custom() }),

		huh.NewGroup(
			huh.NewConfirm().Title("Keep A Better Antivirus up to date automatically?").
				Description("Once a day it checks GitHub and installs a new version, but only if the release is signed with ABA's release key and the download matches its signed checksum.").
				Affirmative("Yes, automatically").Negative("No, I'll update myself").Value(&autoUpdate),
		).WithHideFunc(func() bool { return mode == modeKeep && !updateUnasked }),

		huh.NewGroup(
			huh.NewNote().Title("Ready").DescriptionFunc(func() string {
				tr := trapAnswers{asked: trapsAsked(), clipOK: clipOK, minerOK: minerOK, clippers: catchClippers, miners: catchMiners,
					shieldAsked: shieldAsked(), shieldOK: shieldOK, shield: shieldCats, undoOK: undoOK, undo: undoNow}
				if !tr.asked && ex != nil {
					tr.clippers, tr.miners = ex.ClipboardBait, ex.MinerTrap
				}
				if !tr.shieldAsked && ex != nil && ex.NetShield.On {
					tr.shield = ex.NetShield.Categories
				} else if !tr.shieldAsked {
					tr.shield = nil
				}
				return noteText(reviewSummary(mode, len(o.Baits)+len(o.CustomBaits), o.Preset, phoneKind, ntfyTopic, canaryOn && custom() || (mode == modeKeep && canaryEmail != ""), autoUpdate, learning, warnResponds(o.Preset, warnActs), tr))
			}, []any{&mode, &o.Baits, &o.Preset, &phoneKind, &ntfyTopic, &canaryOn, &autoUpdate, &learning, &warnActs, &catchClippers, &catchMiners, &shieldCats}),
			huh.NewConfirm().Title(map[bool]string{true: "Go ahead?", false: "Install A Better Antivirus?"}[ex != nil]).
				Affirmative(map[bool]string{true: "Apply", false: "Install"}[ex != nil]).Negative("Cancel").Value(&confirm),
		),
	).WithTheme(Theme()).WithKeyMap(KeyMap()).WithShowHelp(true).WithWidth(formW)

	finish := func() (install.Options, bool) {
		if !confirm {
			return o, false
		}
		// The traps: set as answered, and only when they were asked about.
		o.ClipboardBait, o.MinerTrap, o.NetShield, o.Undo = nil, nil, nil, nil
		if shieldAsked() {
			cats := netshield.NormalizeCategories(shieldCats)
			o.NetShield = &cats
		}
		if trapsAsked() {
			if clipOK {
				o.ClipboardBait = &catchClippers
			}
			if minerOK {
				o.MinerTrap = &catchMiners
			}
		}
		if mode == modeKeep && ex != nil {
			// Same settings as now; only the install itself is redone.
			if ex.Preset == "custom" {
				o.Responses = ex.Responses
			}
			o.Phone = sec.Phone
			o.CanaryEmail = sec.Canary.Email
			o.AutoUpdate = autoUpdate
			return o, true
		}
		if o.Preset == "custom" {
			o.Responses = map[config.Tier][]config.Action{}
			for _, a := range warnActs {
				o.Responses[config.TierWarn] = append(o.Responses[config.TierWarn], config.Action(a))
			}
			for _, a := range critActs {
				o.Responses[config.TierCritical] = append(o.Responses[config.TierCritical], config.Action(a))
			}
		}
		if mode == modeRecommended && !plantSynced {
			o.Baits = without(o.Baits, syncIDs)
		}
		if mode == modeRecommended || !warnResponds(o.Preset, warnActs) {
			if learning != "keep" {
				learning = "0" // nothing for learning mode to hold back with this response
			}
		}
		if learning == "keep" {
			o.KeepLearning = true
		} else {
			o.KeepLearning = false
			o.LearningDays, _ = strconv.Atoi(learning)
		}
		o.PhoneMinTier = config.Tier(minTier)
		o.CleanRecent = cleanRecent
		o.AutoUpdate = autoUpdate
		o.Phone = config.PhoneConfig{Kind: phoneKind}
		switch phoneKind {
		case "ntfy":
			o.Phone.Ntfy = config.NtfyConfig{Server: strings.TrimSpace(ntfyServer), Topic: strings.TrimSpace(ntfyTopic), Token: ntfyToken}
		case "discord":
			o.Phone.Discord = config.DiscordConfig{WebhookURL: strings.TrimSpace(webhook)}
		case "pushover":
			o.Phone.Pushover = config.PushoverConfig{AppToken: strings.TrimSpace(poApp), UserKey: strings.TrimSpace(poUser)}
		case "email":
			em.Port, _ = strconv.Atoi(emPort)
			em.ImplicitTLS = em.Port == 465
			em.Host, em.To = strings.TrimSpace(em.Host), strings.TrimSpace(em.To)
			o.Phone.Email = em
		}
		if canaryOn && custom() {
			o.CanaryEmail = strings.TrimSpace(canaryEmail)
		} else if mode == modeRecommended {
			o.CanaryEmail = ""
		}
		return o, true
	}
	setMode := func(m, phone string) { mode, phoneKind = m, phone }
	return &wizard{form: form, finish: finish, setMode: setMode}
}

// presetDetail explains a response preset in plain words.
func presetDetail(id string) string {
	switch id {
	case "alert":
		return "Tell you, and nothing else. ABA never touches a process or the network."
	case "balanced":
		return "A critical reader (an unsigned program from Temp or Downloads, a script host, anything going through several apps' data) is frozen and cut off from the internet; the rest of your " + platform.PC + " stays online. Merely suspicious readers just alert you."
	case "strict":
		return "Critical readers are frozen and the whole " + platform.PC + " is cut off from the network until you say so. Suspicious readers are frozen too: expect to confirm a few of your own apps at first."
	case "custom":
		return "Choose what happens for suspicious and for critical readers yourself."
	}
	return ""
}

// trapAnswers is what the review says about the traps.
type trapAnswers struct {
	asked            bool // the questions were on screen
	clipOK, minerOK  bool // offered on this system
	clippers, miners bool
	// NetShield: asked, offered here, the lists picked.
	shieldAsked, shieldOK bool
	shield                []string
	// Ransomware undo (never asked): available here, on now.
	undoOK, undo bool
}

// rows are the review's lines about the traps.
func (t trapAnswers) rows() [][2]string {
	var rows [][2]string
	if t.clipOK {
		if t.clippers {
			rows = append(rows, [2]string{"Clippers", "detected" + Fainter.Render("  ·  a fake wallet address when you're away from your PC")})
		} else {
			rows = append(rows, [2]string{"Clippers", Fainter.Render("not watched  ·  turn on later with ") + Code.Render("aba clipboard on")})
		}
	}
	if t.minerOK {
		if t.miners {
			rows = append(rows, [2]string{"Miners", "detected" + Fainter.Render("  ·  a fake mining pool on this "+platform.PC)})
		} else {
			rows = append(rows, [2]string{"Miners", Fainter.Render("not watched  ·  turn on later with ") + Code.Render("aba miners on")})
		}
	}
	if t.undoOK {
		if t.undo {
			rows = append(rows, [2]string{"Ransomware undo", "on" + Fainter.Render("  ·  copies of your disk, to put files back after a catch")})
		} else {
			rows = append(rows, [2]string{"Ransomware undo", Fainter.Render("off  ·  uses disk space; if you want it: ") + Code.Render("aba undo on")})
		}
	}
	if t.shieldOK {
		if len(t.shield) > 0 {
			var names []string
			for _, id := range netshield.NormalizeCategories(t.shield) {
				c, _ := netshield.CategoryByID(id)
				names = append(names, strings.ToLower(c.Label))
			}
			rows = append(rows, [2]string{"NetShield", "blocks " + strings.Join(names, ", ")})
		} else {
			rows = append(rows, [2]string{"NetShield", Fainter.Render("off  ·  turn on later with ") + Code.Render("aba netshield on")})
		}
	}
	return rows
}

// reviewSummary is the last screen before installing: what's about to happen.
func reviewSummary(mode string, nBaits int, preset, phone, topic string, canary, autoUpdate bool, learning string, learningMatters bool, traps trapAnswers) string {
	if mode == modeKeep {
		s := "ABA will be reinstalled in place with your current settings:\n" +
			Fainter.Render("program files, the background service, Windows auditing and your baits are checked and repaired.")
		if traps.asked || traps.shieldAsked {
			s += "\n\nAnd from now on:\n" + KV(traps.rows())
		}
		return s
	}
	name := map[string]string{"alert": "Alert only", "balanced": "Balanced", "strict": "Strict", "custom": "Custom"}[preset]
	rows := [][2]string{
		{"Baits", fmt.Sprintf("%d fake files and app profiles", nBaits)},
		{"Response", name + Fainter.Render("  ·  "+presetShort(preset))},
	}
	if learningMatters && learning != "0" && learning != "keep" && mode == modeCustom {
		rows = append(rows, [2]string{"Learning", learning + " days" + Fainter.Render("  ·  critical threats are stopped from the start")})
	}
	switch phone {
	case "":
		rows = append(rows, [2]string{"Phone", Fainter.Render("off  ·  turn on later with ") + Code.Render("aba configure")})
	case "ntfy":
		rows = append(rows, [2]string{"Phone", "ntfy, topic " + topic + Fainter.Render("  ·  a test is sent at the end")})
	default:
		rows = append(rows, [2]string{"Phone", strings.ToUpper(phone[:1]) + phone[1:] + Fainter.Render("  ·  a test is sent at the end")})
	}
	if canary {
		rows = append(rows, [2]string{"Canary", "on"})
	}
	rows = append(rows, traps.rows()...)
	if autoUpdate {
		rows = append(rows, [2]string{"Updates", "automatic" + Fainter.Render("  ·  signed releases only")})
	} else {
		rows = append(rows, [2]string{"Updates", "manual" + Fainter.Render("  ·  ") + Code.Render("aba update")})
	}
	rows = append(rows, [2]string{"Installs to", paths.InstallDir()})
	return KV(rows)
}

func presetShort(id string) string {
	switch id {
	case "alert":
		return "alerts only, never acts"
	case "balanced":
		return "critical readers frozen and cut off"
	case "strict":
		return "critical: " + platform.PC + " isolated · suspicious: frozen"
	}
	return "your own choice of actions"
}

// noteText escapes text for a huh Note, which treats \ _ * and ` as markup
// (Windows paths and user names are full of them).
func noteText(s string) string {
	return strings.NewReplacer(`\`, `\\`, "_", `\_`, "*", `\*`, "`", "\\`").Replace(s)
}

// KeyMap is huh's default without type-to-filter (the lists are short, and
// the "/ filter" hint is just noise).
func KeyMap() *huh.KeyMap {
	k := huh.NewDefaultKeyMap()
	k.Select.Filter.SetEnabled(false)
	k.MultiSelect.Filter.SetEnabled(false)
	return k
}

// warnResponds reports whether suspicious (warn) readers get any response
// beyond an alert; only then does learning mode change anything.
func warnResponds(preset string, customWarn []string) bool {
	if preset == "custom" {
		return len(customWarn) > 0
	}
	p, ok := config.PresetByID(preset)
	return ok && len(p.Responses[config.TierWarn]) > 0
}

func validURL(s string) error {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("enter a full URL starting with https://")
	}
	return nil
}

func validEmail(s string) error {
	if _, err := mail.ParseAddress(strings.TrimSpace(s)); err != nil {
		return errors.New("enter a valid email address")
	}
	return nil
}

func randomWord() string {
	const letters = "abcdefghijkmnpqrstuvwxyz23456789"
	b := make([]byte, 10)
	for i := range b {
		b[i] = letters[int(randByte())%len(letters)]
	}
	return string(b)
}

// without returns xs minus the ones in drop.
func without(xs, drop []string) []string {
	skip := map[string]bool{}
	for _, d := range drop {
		skip[d] = true
	}
	var out []string
	for _, x := range xs {
		if !skip[x] {
			out = append(out, x)
		}
	}
	return out
}
