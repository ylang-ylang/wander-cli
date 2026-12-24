package version

import "fmt"

var (
	Version = "0.1.0"
	Commit  = "dev"
	Date    = "unknown"
)

type Info struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Date    string `json:"date"`
}

func Current() Info {
	return Info{
		Version: Version,
		Commit:  Commit,
		Date:    Date,
	}
}

func String() string {
	return fmt.Sprintf("wander %s (commit %s, built %s)", Version, Commit, Date)
}
