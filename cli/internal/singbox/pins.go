package singbox

// Version is the only sing-box pfarm runs.
const Version = "1.14.2"

// Release is one official sing-box archive and what it must hash to.
type Release struct {
	URL           string
	ArchiveSHA256 string
	BinarySHA256  string // of the sing-box file inside the archive
}

// Pinned is the official release for a supported platform. The darwin values
// match app/scripts/singbox.pins.json; the linux ones are the plain (glibc)
// archives.
func Pinned(goos, goarch string) Release {
	platform := goos + "-" + goarch
	pin := map[string][2]string{
		"linux-amd64": {
			"a684484d7477d1437282ee411f4d131d0340aaad60a7868841ebd5d87dd8a0c6",
			"fc9c6e6ab345f045b16a0ed10d1ff28d68e8e56e7749fca30738d1406e98d7b8",
		},
		"linux-arm64": {
			"b43a1fb1bda131c6653576741ce527eb2bdeab7c9308ca90ee8b972abb7e4a7f",
			"b8610f45abb7e967e195264383f5cbd20fba7821a3c37e3a8c4c5ab6cad28eac",
		},
		"darwin-amd64": {
			"b0bfb0dc70a5fc708710b9f5ea98b9ee76d40fa4169928d25d73edc4331df2fe",
			"77feeed2b0db6ca7396e323b6c12329da1357639ed917ec0d1d793755a01227e",
		},
		"darwin-arm64": {
			"925c5382eca8492b0150f868a6db20b18290a38700e621724b3703fd453e032d",
			"d652879eed7e38b866fa980bc2e119dcdb13968fe5e6583670293a258686d0e7",
		},
	}[platform]
	return Release{
		URL:           "https://github.com/SagerNet/sing-box/releases/download/v" + Version + "/sing-box-" + Version + "-" + platform + ".tar.gz",
		ArchiveSHA256: pin[0],
		BinarySHA256:  pin[1],
	}
}
