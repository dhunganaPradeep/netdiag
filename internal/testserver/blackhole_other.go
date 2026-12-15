//go:build !linux

package testserver

func listenBlackhole() (string, func(), error) {
	return "", nil, errBlackholeUnsupported
}
