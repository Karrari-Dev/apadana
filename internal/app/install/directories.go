package install

import "path"

func installDirectoryPath(p string) bool {
	switch p {
	case "/opt/apadana", "/opt/apadana/bin", configDirectory, dataDirectory, stateDirectory, dataDirectory + "/api", dataDirectory + "/local-node", dataDirectory + "/wireguard", dataDirectory + "/policy", postgresData, "/run/apadana", postgresSocket:
		return true
	}
	return path.Dir(p) == dataDirectory+"/policy" && uuid(path.Base(p))
}
