package utils

import (
	"crypto/rand"
	"encoding/base32"
)

var (
	randomServiceNameSuffixEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

	randomServiceNameAdjectives = [32]string{
		"bouncy", "bravo", "candy", "cosmic", "dapper", "fancy", "fizzy", "fuzzy",
		"gentle", "golden", "happy", "hyper", "jazzy", "jolly", "lucky", "magic",
		"mellow", "minty", "misty", "neon", "nova", "peppy", "pixel", "rapid",
		"snappy", "sunny", "swift", "tidy", "turbo", "vivid", "wavy", "zesty",
	}
	randomServiceNameNouns = [32]string{
		"alpaca", "badger", "banjo", "beacon", "comet", "cricket", "dragon", "falcon",
		"fox", "gecko", "harbor", "heron", "koala", "lemur", "mango", "narwhal",
		"nebula", "otter", "panda", "pepper", "phoenix", "puffin", "quokka", "radar",
		"rocket", "taco", "tiger", "toucan", "walrus", "willow", "wombat", "yeti",
	}
)

// RandomServiceName returns a readable DNS label with an 80-bit CSPRNG suffix.
// The result is an ordinary service name and contains no identity data.
func RandomServiceName() string {
	var b [12]byte         // Two word selectors followed by an 80-bit suffix.
	_, _ = rand.Read(b[:]) // crypto/rand.Read never returns an error.
	return randomServiceNameAdjectives[b[0]%32] + "-" + randomServiceNameNouns[b[1]%32] + "-" + randomServiceNameSuffixEncoding.EncodeToString(b[2:])
}
