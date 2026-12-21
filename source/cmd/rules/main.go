// Offline utility. Never distribute the private seed.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"nova/source/internal/catalog"
	"nova/source/internal/peid"
	"os"
	"time"
)

func must(e error) {
	if e != nil {
		fmt.Fprintln(os.Stderr, "Ошибка:", e)
		os.Exit(1)
	}
}
func write(p string, b []byte) {
	f, e := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(e)
	_, e = f.Write(b)
	must(e)
	must(f.Close())
}
func main() {
	a := os.Args
	if len(a) == 3 && a[1] == "inspect" {
		f, e := os.Open(a[2])
		must(e)
		defer f.Close()
		st, e := f.Stat()
		must(e)
		if !st.Mode().IsRegular() || st.Size() > 512<<20 {
			must(fmt.Errorf("нужен файл до 512 МиБ"))
		}
		h := sha256.New()
		_, e = io.Copy(h, f)
		must(e)
		code := peid.CodeHash(f, st.Size())
		end, e := f.Stat()
		must(e)
		if end.Size() != st.Size() || !end.ModTime().Equal(st.ModTime()) {
			must(fmt.Errorf("файл изменён"))
		}
		fmt.Printf("SHA-256 %x\nNovaPE1 %s\n", h.Sum(nil), code)
		return
	}
	if len(a) == 3 && a[1] == "keygen" {
		pub, k, e := ed25519.GenerateKey(nil)
		must(e)
		write(a[2], k.Seed())
		fmt.Println("SHA-256 ключа", catalog.Digest(pub))
		return
	}
	if len(a) != 5 || a[1] != "sign" {
		fmt.Println("rules inspect FILE | rules keygen private.seed | rules sign private.seed rules.json update.nova")
		os.Exit(2)
	}
	seed, e := os.ReadFile(a[2])
	must(e)
	if len(seed) != ed25519.SeedSize {
		must(fmt.Errorf("неверный размер закрытого ключа"))
	}
	k := ed25519.NewKeyFromSeed(seed)
	raw, e := os.ReadFile(a[3])
	must(e)
	var r catalog.Rules
	must(json.Unmarshal(raw, &r))
	must(catalog.Validate(r, 1, time.Now()))
	b, e := json.Marshal(catalog.Packet{Payload: raw, Public: k.Public().(ed25519.PublicKey), Signature: ed25519.Sign(k, raw)})
	must(e)
	if len(b) > 2<<20 {
		must(fmt.Errorf("пакет превышает 2 МиБ"))
	}
	write(a[4], b)
	fmt.Println("Создан пакет версии", r.Version)
}
