package ocserv

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

const (
	cryptAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	cryptRounds   = 5000
	cryptSaltMax  = 16
)

type remembered struct {
	hash string
	mark [sha256.Size]byte
}

var (
	rememberMu  sync.Mutex
	rememberKey []byte
	rememberMap = map[string]remembered{}
)

func shaCrypt(password, salt []byte, rounds int, custom bool) string {
	if len(salt) > cryptSaltMax {
		salt = salt[:cryptSaltMax]
	}
	b := sha256.New()
	b.Write(password)
	b.Write(salt)
	b.Write(password)
	sumB := b.Sum(nil)
	a := sha256.New()
	a.Write(password)
	a.Write(salt)
	n := len(password)
	for ; n > 32; n -= 32 {
		a.Write(sumB)
	}
	a.Write(sumB[:n])
	for n = len(password); n > 0; n >>= 1 {
		if n&1 != 0 {
			a.Write(sumB)
		} else {
			a.Write(password)
		}
	}
	sumA := a.Sum(nil)
	dp := sha256.New()
	for range len(password) {
		dp.Write(password)
	}
	sumDP := dp.Sum(nil)
	p := make([]byte, 0, len(password))
	for n = len(password); n > 32; n -= 32 {
		p = append(p, sumDP...)
	}
	p = append(p, sumDP[:n]...)
	ds := sha256.New()
	for range 16 + int(sumA[0]) {
		ds.Write(salt)
	}
	sumDS := ds.Sum(nil)
	s := make([]byte, 0, len(salt))
	for n = len(salt); n > 32; n -= 32 {
		s = append(s, sumDS...)
	}
	s = append(s, sumDS[:n]...)
	c := sumA
	h := sha256.New()
	for i := range rounds {
		h.Reset()
		if i&1 != 0 {
			h.Write(p)
		} else {
			h.Write(c)
		}
		if i%3 != 0 {
			h.Write(s)
		}
		if i%7 != 0 {
			h.Write(p)
		}
		if i&1 != 0 {
			h.Write(c)
		} else {
			h.Write(p)
		}
		c = h.Sum(c[:0])
	}
	clear(p)
	var out strings.Builder
	out.WriteString("$5$")
	if custom {
		out.WriteString("rounds=")
		out.WriteString(strconv.Itoa(rounds))
		out.WriteByte('$')
	}
	out.Write(salt)
	out.WriteByte('$')
	encode := func(b2, b1, b0 byte, count int) {
		w := uint(b2)<<16 | uint(b1)<<8 | uint(b0)
		for range count {
			out.WriteByte(cryptAlphabet[w&0x3f])
			w >>= 6
		}
	}
	order := [][3]int{{0, 10, 20}, {21, 1, 11}, {12, 22, 2}, {3, 13, 23}, {24, 4, 14}, {15, 25, 5}, {6, 16, 26}, {27, 7, 17}, {18, 28, 8}, {9, 19, 29}}
	for _, o := range order {
		encode(c[o[0]], c[o[1]], c[o[2]], 4)
	}
	encode(0, c[31], c[30], 3)
	return out.String()
}

func parseCrypt(encoded string) (salt []byte, rounds int, custom bool, ok bool) {
	rest, found := strings.CutPrefix(encoded, "$5$")
	if !found {
		return nil, 0, false, false
	}
	rounds = cryptRounds
	if value, after, has := strings.Cut(rest, "$"); has && strings.HasPrefix(value, "rounds=") {
		parsed, err := strconv.Atoi(strings.TrimPrefix(value, "rounds="))
		if err != nil || parsed < 1000 || parsed > 1000000 {
			return nil, 0, false, false
		}
		rounds, custom, rest = parsed, true, after
	}
	saltText, digest, has := strings.Cut(rest, "$")
	if !has || saltText == "" || len(saltText) > cryptSaltMax || len(digest) != 43 {
		return nil, 0, false, false
	}
	for _, text := range []string{saltText, digest} {
		for i := 0; i < len(text); i++ {
			if strings.IndexByte(cryptAlphabet, text[i]) < 0 {
				return nil, 0, false, false
			}
		}
	}
	return []byte(saltText), rounds, custom, true
}

func cryptMatches(encoded string, password []byte) bool {
	salt, rounds, custom, ok := parseCrypt(encoded)
	if !ok {
		return false
	}
	return hmac.Equal([]byte(shaCrypt(password, salt, rounds, custom)), []byte(encoded))
}

func newCrypt(password []byte) (string, error) {
	raw := make([]byte, cryptSaltMax)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	for i := range raw {
		raw[i] = cryptAlphabet[int(raw[i])&0x3f]
	}
	return shaCrypt(password, raw, cryptRounds, false), nil
}

func rememberMark(name string, password []byte, hash string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, rememberKey)
	mac.Write([]byte(name))
	mac.Write([]byte{0})
	mac.Write(password)
	mac.Write([]byte{0})
	mac.Write([]byte(hash))
	var mark [sha256.Size]byte
	mac.Sum(mark[:0])
	return mark
}

func existingHashes(existing []byte) map[string]string {
	hashes := map[string]string{}
	seen := map[string]bool{}
	for _, line := range bytes.Split(existing, []byte{'\n'}) {
		fields := strings.Split(string(line), ":")
		if len(fields) != 3 || fields[0] == "" {
			continue
		}
		if seen[fields[0]] {
			delete(hashes, fields[0])
			continue
		}
		seen[fields[0]] = true
		hashes[fields[0]] = fields[2]
	}
	return hashes
}

func validRenderedPasswd(body []byte, logins []Login) bool {
	for _, login := range logins {
		row, rest, ok := bytes.Cut(body, []byte{'\n'})
		if !ok {
			return false
		}
		hash, ok := strings.CutPrefix(string(row), login.Name+":users:")
		if !ok {
			return false
		}
		if _, _, _, ok := parseCrypt(hash); !ok {
			return false
		}
		body = rest
	}
	return len(body) == 0
}

func RenderPasswd(existing []byte, logins []Login) ([]byte, error) {
	rememberMu.Lock()
	defer rememberMu.Unlock()
	if rememberKey == nil {
		rememberKey = make([]byte, 32)
		if _, err := rand.Read(rememberKey); err != nil {
			rememberKey = nil
			return nil, err
		}
	}
	hashes := existingHashes(existing)
	result := make([]string, len(logins))
	var verify []int
	for i, login := range logins {
		have := hashes[login.Name]
		if have == "" {
			continue
		}
		if known, ok := rememberMap[login.Name]; ok && known.hash == have {
			if mark := rememberMark(login.Name, login.Password, have); hmac.Equal(known.mark[:], mark[:]) {
				result[i] = have
				continue
			}
		}
		verify = append(verify, i)
	}
	workers := runtime.GOMAXPROCS(0)
	var wg sync.WaitGroup
	next := make(chan int)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				if have := hashes[logins[i].Name]; cryptMatches(have, logins[i].Password) {
					result[i] = have
				}
			}
		}()
	}
	for _, i := range verify {
		next <- i
	}
	close(next)
	wg.Wait()
	kept := make(map[string]remembered, len(logins))
	var out bytes.Buffer
	for i, login := range logins {
		if result[i] == "" {
			created, err := newCrypt(login.Password)
			if err != nil {
				return nil, err
			}
			result[i] = created
		}
		kept[login.Name] = remembered{hash: result[i], mark: rememberMark(login.Name, login.Password, result[i])}
		out.WriteString(login.Name)
		out.WriteString(":users:")
		out.WriteString(result[i])
		out.WriteByte('\n')
	}
	rememberMap = kept
	return out.Bytes(), nil
}
