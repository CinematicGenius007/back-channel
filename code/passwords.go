package main

// Rules for new passwords. Existing passwords keep working whatever they are; these
// checks run only when a password is chosen (sign-up, /passwd, /admin useradd/usermod).
//
// Length is what matters most against guessing, so the minimum is 10 characters. On top
// of that a password is refused if it is one of the 4,000 most common passwords of that
// length (embedded, about 46 KB), if it contains the username, or if it is one character
// repeated. No composition rules (digits, symbols): they make passwords harder to
// remember without making them much harder to guess.

import (
	_ "embed"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

const minPassLen = 10

//go:embed common-passwords.txt
var commonPasswordsRaw string

var (
	commonOnce      sync.Once
	commonPasswords map[string]bool
)

func isCommonPassword(pw string) bool {
	commonOnce.Do(func() {
		commonPasswords = map[string]bool{}
		for _, l := range strings.Split(commonPasswordsRaw, "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				commonPasswords[l] = true
			}
		}
	})
	return commonPasswords[strings.ToLower(pw)]
}

// passwordProblem returns why pw cannot be used as a new password for user, or "".
func passwordProblem(pw, user string) string {
	if utf8.RuneCountInString(pw) < minPassLen {
		return "password: at least " + strconv.Itoa(minPassLen) + " characters"
	}
	if isCommonPassword(pw) {
		return "password: that is one of the most common passwords, choose another"
	}
	lower := strings.ToLower(pw)
	if u := strings.ToLower(strings.TrimSpace(user)); len(u) >= 3 && strings.Contains(lower, u) {
		return "password: must not contain the username"
	}
	if strings.Count(pw, pw[:1]) == len(pw) {
		return "password: must not be one character repeated"
	}
	return ""
}

// hashIterOf returns the PBKDF2 iteration count recorded in a stored hash, or 0.
func hashIterOf(stored string) int {
	parts := strings.Split(stored, "$")
	if len(parts) != 5 {
		return 0
	}
	n, _ := strconv.Atoi(parts[2])
	return n
}
