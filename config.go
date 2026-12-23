package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

// ListSource is one remote or local blocklist. Group and Desc drive the
// dashboard so each switch explains what it blocks and when to turn it off.
type ListSource struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Enabled bool   `json:"enabled"`
	Group   string `json:"group,omitempty"`
	Desc    string `json:"desc,omitempty"`
}

const hageziBase = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/"

// aiSettingsVer marks the current set of AI defaults, so configs written before
// the self-learning fields get them filled in once on load.
const aiSettingsVer = 2

func hg(file, name, group, desc string, on bool) ListSource {
	return ListSource{Name: name, URL: hageziBase + file + ".txt", Enabled: on, Group: group, Desc: desc}
}

// catalog is the full set of blocklists Adless knows about. Each is an
// independent toggle: turn one off if blocking it breaks a service you use.
func catalog() []ListSource {
	return []ListSource{
		// Core ad/tracker protection (HaGeZi Multi family) — pick ONE as your base.
		hg("light", "HaGeZi Multi LIGHT", "Core protection", "Basic, size-optimized ad/tracker/telemetry blocking with the fewest false positives.", false),
		hg("multi", "HaGeZi Multi NORMAL", "Core protection", "Standard ad, tracker and telemetry protection.", false),
		hg("pro", "HaGeZi Multi PRO", "Core protection", "Recommended daily driver: ads, trackers, telemetry, phishing, malware and scams.", true),
		hg("pro.plus", "HaGeZi Multi PRO++", "Core protection", "More aggressive than PRO; may occasionally break a site.", false),
		hg("pro.mini", "HaGeZi Multi PRO mini", "Core protection", "A lean PRO for very low-memory setups.", false),
		hg("ultimate", "HaGeZi Multi ULTIMATE", "Core protection", "Maximum and most aggressive; expect some breakage.", false),

		// Security feeds.
		hg("tif.medium", "HaGeZi Threat Intel (Medium)", "Security", "Balanced malware/phishing/scam feed. Good paired with PRO.", true),
		hg("tif", "HaGeZi Threat Intel (Full)", "Security", "Strong security feed; higher chance of false positives.", false),
		hg("tif.mini", "HaGeZi Threat Intel (Mini)", "Security", "Light security feed.", false),
		hg("fake", "HaGeZi Fake / Scam", "Security", "Blocks scam, trap and fake shopping sites.", false),
		hg("hoster", "HaGeZi Badware Hoster", "Security", "Blocks hosts known to serve malware.", false),
		hg("dyndns", "HaGeZi DynDNS Abuse", "Security", "Blocks dynamic-DNS endpoints often abused by malware.", false),

		// Annoyances.
		hg("popupads", "HaGeZi Pop-Up Ads", "Annoyances", "Stops intrusive and malicious pop-ups.", true),

		// Content control.
		hg("gambling", "HaGeZi Gambling", "Content control", "Blocks gambling sites (full list).", false),
		hg("gambling.medium", "HaGeZi Gambling (Medium)", "Content control", "Blocks gambling sites (balanced list).", false),
		hg("anti.piracy", "HaGeZi Anti-Piracy", "Content control", "Blocks piracy / warez sites.", false),
		hg("nosafesearch", "HaGeZi Force SafeSearch", "Content control", "Blocks search engines that skip SafeSearch, forcing kid-safe results.", false),
		hg("doh", "HaGeZi Encrypted-DNS Bypass", "Content control", "Blocks DoH/VPN/proxy endpoints so devices can't bypass this filter. Turn off if your own DoH stops working.", false),

		// Built-in device/OS trackers — off by default; enable per vendor you own.
		hg("native.winoffice", "HaGeZi Microsoft Trackers", "Device trackers", "Windows/Office telemetry. Disable if Windows Update or Office sign-in misbehaves.", false),
		hg("native.apple", "HaGeZi Apple Trackers", "Device trackers", "Apple device/OS telemetry. Disable if iCloud/Apple services misbehave.", false),
		hg("native.amazon", "HaGeZi Amazon Trackers", "Device trackers", "Amazon device/app telemetry.", false),
		hg("native.samsung", "HaGeZi Samsung Trackers", "Device trackers", "Samsung device telemetry.", false),
		hg("native.xiaomi", "HaGeZi Xiaomi Trackers", "Device trackers", "Xiaomi device telemetry.", false),
		hg("native.huawei", "HaGeZi Huawei Trackers", "Device trackers", "Huawei device telemetry.", false),
		hg("native.oppo-realme", "HaGeZi OPPO/Realme Trackers", "Device trackers", "OPPO & Realme device telemetry.", false),
		hg("native.vivo", "HaGeZi Vivo Trackers", "Device trackers", "Vivo device telemetry.", false),
		hg("native.tiktok", "HaGeZi TikTok Trackers", "Device trackers", "TikTok in-app telemetry.", false),
		hg("native.lgwebos", "HaGeZi LG webOS Trackers", "Device trackers", "LG smart-TV telemetry.", false),
		hg("native.roku", "HaGeZi Roku Trackers", "Device trackers", "Roku device telemetry.", false),

		// Other well-known lists (kept available, off by default).
		{Name: "AdGuard DNS filter", URL: "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt", Enabled: false, Group: "Other", Desc: "AdGuard's own base DNS filter."},
		{Name: "AdAway hosts", URL: "https://adaway.org/hosts.txt", Enabled: false, Group: "Other", Desc: "Classic mobile ad hosts list."},
		{Name: "StevenBlack unified", URL: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", Enabled: false, Group: "Other", Desc: "Popular unified hosts list (ads + malware)."},
	}
}

// ProtectionLevel is a friendly, brand-free preset over the raw blocklists, so
// the dashboard shows "Pro" instead of a wall of HaGeZi list names. Each level
// enables a fixed set of catalog lists (by Name); custom lists are left alone.
type ProtectionLevel struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Desc  string   `json:"desc"`
	lists []string // catalog list Names enabled at this level
}

func protectionLevels() []ProtectionLevel {
	return []ProtectionLevel{
		{
			ID:   "basic",
			Name: "Basic",
			Desc: "Blocks ads, trackers and telemetry. Lightest option — least likely to break any site.",
			lists: []string{
				"HaGeZi Multi LIGHT",
			},
		},
		{
			ID:   "pro",
			Name: "Pro",
			Desc: "Recommended. Everything in Basic plus malware, phishing and scam protection, and stops intrusive pop-ups.",
			lists: []string{
				"HaGeZi Multi PRO",
				"HaGeZi Threat Intel (Medium)",
				"HaGeZi Pop-Up Ads",
			},
		},
		{
			ID:   "max",
			Name: "Pro++",
			Desc: "Maximum protection. More aggressive filtering plus fake-shop blocking and device/OS telemetry (Windows, Apple, phones, smart TVs). Catches the most; may occasionally break a site.",
			lists: []string{
				"HaGeZi Multi PRO++",
				"HaGeZi Threat Intel (Medium)",
				"HaGeZi Pop-Up Ads",
				"HaGeZi Fake / Scam",
				"HaGeZi Badware Hoster",
				"HaGeZi Microsoft Trackers",
				"HaGeZi Apple Trackers",
				"HaGeZi Amazon Trackers",
				"HaGeZi Samsung Trackers",
				"HaGeZi Xiaomi Trackers",
				"HaGeZi Huawei Trackers",
				"HaGeZi OPPO/Realme Trackers",
				"HaGeZi Vivo Trackers",
				"HaGeZi TikTok Trackers",
				"HaGeZi LG webOS Trackers",
				"HaGeZi Roku Trackers",
			},
		},
	}
}

// levelListSet returns the set of catalog list Names a level enables.
func levelListSet(id string) map[string]bool {
	set := map[string]bool{}
	for _, lv := range protectionLevels() {
		if lv.ID == id {
			for _, n := range lv.lists {
				set[n] = true
			}
		}
	}
	return set
}

func validLevel(id string) bool {
	for _, lv := range protectionLevels() {
		if lv.ID == id {
			return true
		}
	}
	return false
}

// applyLevelTo flips enabled flags on known catalog lists to match a level,
// leaving any custom (non-catalog) lists untouched.
func applyLevelTo(lists []ListSource, id string) {
	want := levelListSet(id)
	cat := map[string]bool{}
	for _, l := range catalog() {
		cat[l.Name] = true
	}
	for i := range lists {
		if cat[lists[i].Name] {
			lists[i].Enabled = want[lists[i].Name]
		}
	}
}

// SetLevel switches the active protection preset and saves. Returns false for an
// unknown level id.
func (c *Config) SetLevel(id string) bool {
	if !validLevel(id) {
		return false
	}
	c.mu.Lock()
	c.Level = id
	applyLevelTo(c.Lists, id)
	c.mu.Unlock()
	return c.Save() == nil
}

// Config is the whole of Adless's settings. It is stored as JSON so the
// binary needs no YAML dependency and stays tiny for a low-spec machine.
type Config struct {
	mu sync.RWMutex

	DNSListen    string       `json:"dns_listen"`     // e.g. ":53" or ":5353"
	HTTPListen   string       `json:"http_listen"`    // dashboard address, e.g. ":3000"
	Upstreams    []string     `json:"upstreams"`      // upstream resolvers, host:port
	BlockMode    string       `json:"block_mode"`     // "zero" (0.0.0.0) or "nxdomain"
	Enabled      bool         `json:"enabled"`        // master protection switch
	RefreshHours int          `json:"refresh_hours"`  // how often to re-download lists
	CacheSeconds int          `json:"cache_seconds"`  // max TTL for the answer cache
	AIEnabled    bool         `json:"ai_enabled"`     // run the AI classifier on unlisted domains
	AIMode       string       `json:"ai_mode"`        // "flag" (log only) or "block"
	AIThreshold  float64      `json:"ai_threshold"`   // minimum score to act on, 0..1
	AILearn      bool         `json:"ai_learn"`       // learn online from allow/block/teach feedback
	AIAutoTrain  bool         `json:"ai_autotrain"`   // periodically retrain from fresh lists + feedback
	AITrainDays  int          `json:"ai_train_days"`  // days between auto-retrains
	AISettingsV  int          `json:"ai_settings_v"`  // migration marker for AI defaults
	AuthUser     string       `json:"auth_user,omitempty"` // dashboard admin username
	AuthCred     string       `json:"auth_cred,omitempty"` // pbkdf2$iter$salt$hash (never exposed via API)
	TLSEnabled   bool         `json:"tls_enabled"`    // serve the dashboard over HTTPS
	Level        string       `json:"level"`          // protection preset: basic | pro | max
	Lists        []ListSource `json:"lists"`          // blocklist sources
	UserBlock    []string     `json:"user_block"`     // extra domains to block
	UserAllow    []string     `json:"user_allow"`     // domains to never block
	DataDir      string       `json:"-"`              // where cache/logs live

	path string
}

// DefaultConfig returns sensible settings for a headless home server.
func DefaultConfig(dataDir string) *Config {
	c := &Config{
		DNSListen:    ":53",
		HTTPListen:   ":3000",
		Upstreams:    []string{"9.9.9.9:53", "1.1.1.1:53", "8.8.8.8:53"},
		BlockMode:    "zero",
		Enabled:      true,
		RefreshHours: 24,
		CacheSeconds: 3600,
		AIEnabled:    true,
		AIMode:       "flag", // safe default: surface AI catches without blocking
		AIThreshold:  0.99,
		AILearn:      true,  // learn from your allow/block decisions
		AIAutoTrain:  false, // opt-in: heavier, downloads fresh lists on a schedule
		AITrainDays:  7,
		AISettingsV:  aiSettingsVer,
		DataDir:      dataDir,
		Level:        "pro",
		Lists:        catalog(),
		UserBlock:    []string{},
		UserAllow:    []string{},
	}
	applyLevelTo(c.Lists, c.Level)
	return c
}

// mergeCatalog refreshes a loaded config against the built-in catalog: existing
// lists keep the user's on/off choice but get the latest url/group/description,
// and any newly added catalog lists are appended. Custom lists are left intact.
func (c *Config) mergeCatalog() {
	def := catalog()
	byName := make(map[string]ListSource, len(def))
	for _, d := range def {
		byName[d.Name] = d
	}
	seen := make(map[string]bool, len(c.Lists))
	for i := range c.Lists {
		seen[c.Lists[i].Name] = true
		if d, ok := byName[c.Lists[i].Name]; ok {
			enabled := c.Lists[i].Enabled
			c.Lists[i] = d
			c.Lists[i].Enabled = enabled
		}
	}
	for _, d := range def {
		if !seen[d.Name] {
			c.Lists = append(c.Lists, d)
		}
	}
}

// LoadConfig reads the config file, or writes and returns defaults if absent.
func LoadConfig(dataDir string) (*Config, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil { // may hold a password hash
		return nil, err
	}
	path := filepath.Join(dataDir, "adless.json")
	c := DefaultConfig(dataDir)
	c.path = path
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return c, c.Save()
		}
		return nil, err
	}
	if err := json.Unmarshal(data, c); err != nil {
		return nil, err
	}
	c.DataDir = dataDir
	c.path = path
	if c.AIMode == "" { // config predates the AI layer — apply its defaults
		c.AIEnabled, c.AIMode, c.AIThreshold = true, "flag", 0.99
	}
	if c.AISettingsV < aiSettingsVer { // config predates the self-learning fields
		c.AILearn = true
		if c.AITrainDays == 0 {
			c.AITrainDays = 7
		}
		c.AISettingsV = aiSettingsVer
	}
	c.mergeCatalog() // pick up newly added lists and refreshed descriptions
	if c.Level == "" {
		c.Level = "pro" // config predates protection presets
	}
	_ = c.Save()
	return c, nil
}

// Save writes the config back to disk atomically.
func (c *Config) Save() error {
	c.mu.RLock()
	data, err := json.MarshalIndent(c, "", "  ")
	c.mu.RUnlock()
	if err != nil {
		return err
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil { // holds the password hash
		return err
	}
	return os.Rename(tmp, c.path)
}

func (c *Config) snapshotForAPI() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return map[string]any{
		"dns_listen":    c.DNSListen,
		"http_listen":   c.HTTPListen,
		"upstreams":     c.Upstreams,
		"block_mode":    c.BlockMode,
		"enabled":       c.Enabled,
		"refresh_hours": c.RefreshHours,
		"level":         c.Level,
		"user_block":    c.UserBlock,
		"user_allow":    c.UserAllow,
		"ai_enabled":    c.AIEnabled,
		"ai_mode":       c.AIMode,
		"ai_threshold":  c.AIThreshold,
		"ai_learn":      c.AILearn,
		"ai_autotrain":  c.AIAutoTrain,
		"ai_train_days": c.AITrainDays,
	}
}
