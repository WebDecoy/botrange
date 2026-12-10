// BotRange builds Caddy as a separate process with the Coraza plugin. Keeping
// this command in its own module prevents Caddy's server dependencies from
// becoming dependencies of the BotRange core binary.
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	_ "github.com/corazawaf/coraza-caddy/v2"
)

func main() {
	caddycmd.Main()
}
