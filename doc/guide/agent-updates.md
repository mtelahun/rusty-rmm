# Agent updates

Updating the Agent on Endpoints from the Server, without touching each machine.

## Make a release available

An Admin puts Agent binaries in the Server's Agent releases folder, one folder per version and target: `<version>/<target>/valencermm-agent` (`valencermm-agent.exe` on Windows). [deploy.md](../deploy.md#from-the-server) has a script that downloads a release into it.

```sh
valencermm agent releases    # versions the Server has, newest first
```

## Update

**Web UI:** the **Agent** section on the Endpoint's **Overview** tab shows the version and the last update, and updates this Endpoint to a release the Server has.

**CLI:** one Endpoint, or every Online Endpoint of an Environment:

```sh
valencermm agent update 0.4.2 --endpoint web-01
valencermm agent update 0.4.2 --environment "Home"
valencermm agent updates     # history, newest first
```

## What happens

1. The Agent downloads the binary for its platform from the Server, over its own mutual-TLS connection.
2. It checks the size, the SHA-256 and that the binary reports the expected `--version`.
3. It swaps the binary in, keeping the old one, and restarts its service. The Endpoint is Offline for a few seconds.

The update succeeds when the Agent reconnects on the new version. It fails on the Agent's error or after 30 minutes.

Agents from before Agent updates existed cannot update themselves: update those once by hand ([deploy.md](../deploy.md#by-hand)).
