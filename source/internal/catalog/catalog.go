// Package catalog verifies administrator-reviewed, offline intelligence updates.
package catalog

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
)

type Entry struct{ Name, Reference string }
type Rules struct {
	DeviceProfiles                                 map[string]DeviceProfile `json:"Devices.Profile,omitempty"`
	Manifests                                      map[string]map[string][]string
	Version                                        int
	Expires                                        string
	Domains                                        []string
	Files, Devices, Games, Trusted, Code, Firmware map[string]Entry
	// Keywords: lowercase substrings for registry keys, program names, paths and
	// services. Drivers: lowercase file names of known vulnerable or abused drivers.
	Keywords, Drivers, Tools map[string]Entry
}
type Packet struct {
	Payload   []byte
	Public    []byte
	Signature []byte
}

var Builtin = Rules{Version: 1, Domains: []string{"vanish-cheat.com", "leetcheats.com", "leet-cheats.com", "leet-cheats.ru", "0xcheats.com", "0xcheats.net", "zeuscheats.pro", "gta5cheats.pro", "cheatforce.ru", "fresh-focus.pro", "vector-cheats.com", "cyberhack.pro"},
	Keywords: map[string]Entry{
		"vanishragemp":      {"Vanish RAGE MP", "fresh-focus.pro/cheats/gta-5-rp/"},
		"vanishtrigger":     {"Vanish Trigger", "fresh-focus.pro/cheats/gta-5-rp/"},
		"vanishaltv":        {"Vanish ALT:V", "fresh-focus.pro/cheats/gta-5-rp/"},
		"ванишragemp":       {"Ваниш RAGE MP", "cheatforce.ru/gta5/vanish"},
		"leet1337":          {"Leet (1337)", "fresh-focus.pro/cheats/gta-5-rp/"},
		"1337ragemp":        {"1337 RAGE MP", "leet-cheats.com/products/1"},
		"1337majestic":      {"1337 Majestic", "leet-cheats.ru"},
		"leetragemp":        {"Leet RAGE MP", "fresh-focus.pro/cheats/gta-5-rp/"},
		"leetmajestic":      {"Leet Majestic", "fresh-focus.pro/cheats/gta-5-rp/"},
		"unicoreragemp":     {"Unicore RAGE MP", "fresh-focus.pro/cheats/gta-5-rp/"},
		"nightfallmajestic": {"Nightfall Majestic", "fresh-focus.pro/cheats/gta-5-rp/"},
		"ret9majestic":      {"RET9 Majestic", "fresh-focus.pro/cheats/gta-5-rp/"},
		"vanishcheat":       {"Vanish", "vanish-cheat.com"},
		"leet-cheats":       {"Leet Cheats", "leet-cheats.com"},
		"1337cheats":        {"1337 Cheats", "leet-cheats.ru"},
		"0xcheats":          {"0xCheats", "0xcheats.com"},
		"zeuscheats":        {"Zeus Cheats", "zeuscheats.pro"},
		"gta5cheats":        {"Каталог GTA5Cheats", "gta5cheats.pro"},
		"cheatforce":        {"Каталог CheatForce", "cheatforce.ru"},
		"vector-cheats":     {"Каталог Vector", "vector-cheats.com"},
		"fresh-focus":       {"Каталог Fresh Focus", "fresh-focus.pro"},
		"cyberhack.pro":     {"Каталог CyberHack", "cyberhack.pro"},
		"vanish-cheat":      {"Vanish", "vanish-cheat.com"},
		"leetcheats":        {"Leet Cheats", "leetcheats.com"},
		"pcileech":          {"PCILeech (DMA)", "встроенный список Nova"},
		"leechcore":         {"LeechCore (DMA)", "встроенный список Nova"},
		"memprocfs":         {"MemProcFS (DMA)", "встроенный список Nova"},
		"openfpgaloader":    {"openFPGALoader (прошивка FPGA)", "встроенный список Nova"},
		"vivado":            {"Xilinx Vivado (прошивка FPGA)", "встроенный список Nova"},
		"kmbox":             {"Kmbox (эмуляция ввода)", "встроенный список Nova"},
	},
	Drivers: map[string]Entry{
		"iqvw64e.sys":        {"Intel Ethernet diagnostics (проверить версию)", "LOLDrivers"},
		"capcom.sys":         {"Capcom (проверить версию)", "LOLDrivers"},
		"gdrv.sys":           {"Gigabyte (проверить версию)", "LOLDrivers"},
		"rtcore64.sys":       {"MSI Afterburner RTCore (проверить версию)", "LOLDrivers"},
		"dbutil_2_3.sys":     {"Dell dbutil (проверить версию)", "LOLDrivers"},
		"asio3.sys":          {"ASUS AsIO (проверить версию)", "LOLDrivers"},
		"winring0x64.sys":    {"WinRing0 (проверить версию)", "LOLDrivers"},
		"physmem.sys":        {"Physical memory driver (проверить версию)", "LOLDrivers"},
		"kprocesshacker.sys": {"Process Hacker (драйвер доступа к ядру)", "LOLDrivers"},
	},
}

func Digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

var domain = regexp.MustCompile(`^([a-z0-9][a-z0-9-]{0,62}\.)+[a-z]{2,24}$`)

func Validate(r Rules, prev int, now time.Time) error {
	if err := validateProfiles(r.DeviceProfiles); err != nil {
		return err
	}
	exp, e := time.Parse(time.RFC3339, r.Expires)
	if e != nil || !exp.After(now) || r.Version <= prev || len(r.Domains) == 0 || len(r.Domains) > 250 {
		return errors.New("проверьте срок действия, версию и домены")
	}
	for _, d := range r.Domains {
		if !domain.MatchString(d) || len(d) > 253 {
			return errors.New("недопустимый домен")
		}
	}
	for game, files := range r.Manifests {
		if _, ok := r.Games[game]; !ok || len(files) == 0 || len(files) > 500 {
			return errors.New("проверьте сборку и манифест")
		}
		for name, accepted := range files {
			if len(name) > 200 || name != strings.ToLower(name) || strings.ContainsAny(name, "/\\:") || !strings.HasSuffix(name, ".dll") || len(accepted) == 0 || len(accepted) > 50 {
				return errors.New("неверный список DLL")
			}
			for _, hash := range accepted {
				_, err := hex.DecodeString(hash)
				_, bad := r.Files[hash]
				if err != nil || len(hash) != 64 || bad || hash != strings.ToLower(hash) {
					return errors.New("неверный хеш манифеста")
				}
			}
		}
	}
	for hash := range r.Trusted {
		if _, bad := r.Tools[hash]; bad {
			return errors.New("конфликт доверенного инструмента")
		}
		if _, bad := r.Files[hash]; bad {
			return errors.New("конфликт доверенного и запрещённого файла")
		}
	}
	for hash := range r.Games {
		if _, ok := r.Files[hash]; ok {
			return errors.New("конфликт сигнатуры с доверенной игрой")
		}
	}
	for _, set := range []map[string]Entry{r.Keywords, r.Drivers} {
		if len(set) > 2000 {
			return errors.New("слишком много ключевых слов")
		}
		for k, v := range set {
			if len([]rune(k)) < 4 || len(k) > 64 || strings.ToLower(k) != k || strings.TrimSpace(k) != k || len(strings.TrimSpace(v.Name)) < 2 || len(v.Name) > 160 || len(strings.TrimSpace(v.Reference)) < 6 || len(v.Reference) > 500 {
				return errors.New("ключевое слово: нижний регистр, от 4 символов, имя и источник")
			}
		}
	}
	for _, set := range []map[string]Entry{r.Files, r.Devices, r.Games, r.Trusted, r.Code, r.Firmware, r.Tools} {
		for k, v := range set {
			_, e := hex.DecodeString(k)
			if e != nil || len(k) != 64 || strings.ToLower(k) != k || len(strings.TrimSpace(v.Name)) < 2 || len(v.Name) > 160 || len(strings.TrimSpace(v.Reference)) < 6 || len(v.Reference) > 500 {
				return errors.New("нужны SHA-256, имя и источник проверки")
			}
		}
	}
	return nil
}
func Verify(b []byte, key string, prev int, now time.Time) (Rules, string, error) {
	var p Packet
	var r Rules
	if len(b) > 2<<20 || json.Unmarshal(b, &p) != nil || len(p.Public) != ed25519.PublicKeySize || !ed25519.Verify(p.Public, p.Payload, p.Signature) || json.Unmarshal(p.Payload, &r) != nil {
		return r, "", errors.New("неверный пакет или подпись")
	}
	fp := Digest(p.Public)
	if key != "" && key != fp {
		return r, fp, errors.New("издатель отличается от закреплённого")
	}
	return r, fp, Validate(r, prev, now)
}
