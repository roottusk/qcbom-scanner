package cli

import (
	"fmt"
	"strings"
)

// parsePathAndOut accepts: <path> [--out dir] | [--out dir] <path>
func parsePathAndOut(args []string) (path, outDir string, err error) {
	outDir = "out"
	var positional []string

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--out" || a == "-o":
			if i+1 >= len(args) {
				return "", "", fmt.Errorf("%s requires a directory argument", a)
			}
			outDir = args[i+1]
			i++
		case strings.HasPrefix(a, "--out="):
			outDir = strings.TrimPrefix(a, "--out=")
		case a == "--help" || a == "-h":
			return "", "", fmt.Errorf("help")
		case strings.HasPrefix(a, "-"):
			return "", "", fmt.Errorf("unknown flag %q", a)
		default:
			positional = append(positional, a)
		}
	}

	if len(positional) != 1 {
		return "", "", fmt.Errorf("expected exactly one path argument")
	}
	return positional[0], outDir, nil
}
