package ssc

import ssc.protocol.handshake.HandshakeDemo
import ssc.protocol.stream.SecureStreamDemo

// tudo começa aqui desde que corremos o comando por exemplo ./gradlew run --args="handshake-proxy localhost 8082 sintel.mp4"
// aqui os argumentos são handshake-proxy localhost 8082 sintel.mp4



fun main(args: Array<String>) {
    when (args.firstOrNull()) {
        "auth-client", "auth-proxy", "auth-token-check", "auth-web-proxy", "auth-stream-server" -> {
            try {
                val arguments = args.drop(1).toTypedArray()
                when (args[0]) {
                    "auth-stream-server" -> SecureStreamServer.runAuthenticated(arguments)
                    "auth-web-proxy" -> SecureProxyServer.runAuthenticated(arguments)
                    "auth-client" -> ssc.auth.authentication.LocalAuthenticationCommand.client(arguments)
                    "auth-proxy" -> ssc.auth.authentication.LocalAuthenticationCommand.proxy(arguments)
                    else -> ssc.auth.authentication.LocalAuthenticationCommand.checkToken(arguments)
                }
            } catch (_: Exception) {
                System.err.println("Authentication failed or invalid input; no new session granted")
                kotlin.system.exitProcess(1)
            }
        }
        "auth-server", "admin", "demo-enroll" -> {
            try {
                val arguments = args.drop(1).toTypedArray()
                if (args[0] == "auth-server") ssc.auth.api.AuthApplication.run(arguments)
                else if (args[0] == "demo-enroll") ssc.auth.setup.DemoEnrollment.run(arguments)
                else ssc.auth.api.cli.AdminCommand.run(arguments)
            } catch (exception: Exception) {
                System.err.println("AS operation failed: ${exception.message}")
                kotlin.system.exitProcess(1)
            }
        }
        "setup-identities", "issue-user" -> {
            try {
                val arguments = args.drop(1).toTypedArray()
                if (args[0] == "setup-identities") ssc.auth.setup.SetupCommand.run(arguments)
                else ssc.auth.setup.SetupCommand.runIssueUser(arguments)
            } catch (exception: Exception) {
                System.err.println("Identity setup failed: ${exception.message}")
                kotlin.system.exitProcess(1)
            }
        }
        "handshake-server", "handshake-proxy", "secure-stream-server", "secure-stream-proxy", "secure-server", "secure-proxy" -> { // escolhe o papel e o exercício
            try {
                val arguments = args.drop(1).toTypedArray() // remove o primeiro argumento
                when (args[0]) {
                    "secure-server" -> SecureStreamServer.run(arguments)
                    "secure-proxy" -> SecureProxyServer.run(arguments)
                    "handshake-server" -> HandshakeDemo.server(arguments)
                    "handshake-proxy" -> HandshakeDemo.proxy(arguments)
                    "secure-stream-server" -> SecureStreamDemo.server(arguments)
                    "secure-stream-proxy" -> SecureStreamDemo.proxy(arguments)
                }
            } catch (exception: Exception) {
                System.err.println("Secure protocol failed: ${exception.message}")
                kotlin.system.exitProcess(1)
            }
        }
        "server" -> StreamServer.run(args.drop(1).toTypedArray())
        "proxy" -> ProxySocketServer.run(args.drop(1).toTypedArray())
        else -> println("""
            Usage:
              auth-stream-server <pkiDir> <mediaDir> [port=8082] [bind=127.0.0.1]
              auth-web-proxy <pkiDir> <https-as-url> [httpPort=8080] [localAuthPort=8787] [streamHost=127.0.0.1] [streamPort=8082]
              auth-client <pkiDir> <userId> [username=alice] [course=SSC] [localPort=8787] [--browser]
              auth-proxy <pkiDir> <https-as-url> [localPort=8787]
              auth-token-check <pkiDir> <tokenFile> [audience=stream-01]
              auth-server <pkiDir> [dbPath] [port=8443] [bind=127.0.0.1]
              admin <pkiDir> <https-url> <list|get|create|update|delete|unblock> [arguments]
              setup-identities <new-directory>   (interactive terminal; local development identities)
              issue-user <pkiDir> <userId> <new-directory>   (offline certificate provisioning)
              server [port=8081] [mediaDir=media]
              proxy [port=8080] [originHost=localhost] [originPort=8081] [delayMillis=2000]
              handshake-server [port=8082] [config=config/sservercrypto.config]
              handshake-proxy [host=localhost] [port=8082] [media=sample.mp4] [config=config/proxycrypto.config]
              secure-stream-server [port=8082] [mediaDir=media] [config=config/sservercrypto.config]
              secure-stream-proxy [host=localhost] [port=8082] [media=sample.mp4] [destination=received.mp4] [config=config/proxycrypto.config]
              secure-server [port=8082] [mediaDir=media] [config=config/sservercrypto.config]
              secure-proxy [port=8080] [originHost=localhost] [originPort=8082] [config=config/proxycrypto.config]
            The handshake commands are a separate test; server/proxy still run the plaintext video baseline.
            Start each component in a separate process. Open http://localhost:8080/ in your browser.
        """.trimIndent())
    }
}
