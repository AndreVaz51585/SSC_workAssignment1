/* Segredos por prompt sem eco ou ficheiro montado (Docker); nunca por argumentos da linha de comandos. */
package ssc.auth.api.cli

import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.file.Files
import java.nio.file.Path

object ConsoleSecrets {
    fun read(label: String, passwordFileVariable: String? = null): CharArray {
        val file = passwordFileVariable?.let(System::getenv)
        if (file != null) {
            val path = Path.of(file)
            require(Files.size(path) in 1..8192) { "Ficheiro de password inválido" }
            val bytes = Files.readAllBytes(path)
            try {
                val chars = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                val result = CharArray(chars.remaining()).also(chars::get)
                if (chars.hasArray()) chars.array().fill('\u0000')
                var end = result.size
                if (end > 0 && result[end - 1] == '\n') end--
                if (end > 0 && result[end - 1] == '\r') end--
                return result.copyOf(end).also { result.fill('\u0000'); require(it.isNotEmpty()) }
            } finally { bytes.fill(0) }
        }
        val console = System.console() ?: error("Usar terminal interativo ou configurar $passwordFileVariable")
        return console.readPassword("%s: ", label) ?: error("Leitura cancelada")
    }
}
