# SSC — Work Assignment 2

Autenticação USER/PROXY com ECDSA e certificados X.509, credencial cifrada por ECIES, verificador Argon2id e JWT ES256 emitido pelo Authentication Server (AS). O proxy e o Stream Server negoceiam três suites com ECDHE/HKDF e transmitem MP4 por registos AEAD. A solução reutiliza o streaming, os ranges HTTP e as métricas do WA1.

## Obter o código

A versão de entrega do WA2 está na branch `main`.

```sh
git clone --branch main https://github.com/AndreVaz51585/SSC_workAssignment1.git
cd SSC_workAssignment1
```

Se já existir uma clonagem local, sem alterações por guardar:

```sh
git switch main
git pull --ff-only origin main
```

Os comandos seguintes são executados na raiz da clonagem. A base WA1 mantém-se no histórico Git e o respetivo relatório está em `docs/`.

## Requisitos

- JDK **21**, selecionado em `JAVA_HOME` ou no IDE.
- Docker Desktop/Engine ativo e Docker Compose **2.20 ou superior** (`include` em compose.yaml).
- Internet na primeira compilação para obter dependências/imagens.
- Bash e Python 3 para o script de avaliação.

Executar os comandos na raiz deste repositório. O Gradle Wrapper está incluído; não é necessário instalar Gradle. Em Windows, usar `gradlew.bat` e Bash/WSL para o script de avaliação.

## Arranque e login

Preparar uma vez as identidades locais de demonstração:

```sh
./gradlew prepareDemo
```

Depois arrancar AS, Stream Server e proxy em conjunto:

```sh
docker compose up --build
```

Abrir **http://127.0.0.1:8080/**. Noutro terminal, executar o cliente de login:

```sh
docker compose run --rm client
```

Introduzir o código apresentado na página e a password de demonstração **`ssc-demo-password`**. O utilizador é `alice@example.test` (identificador secundário `alice`, atributo `course=SSC`). Após `AUTH_ACCEPTED`, selecionar `sintel.mp4` ou `bunny.mp4` e reproduzir/avançar/retroceder.

O cliente valida o proxy e assina/cifra a credencial; a privada USER só é montada neste cliente pontual. O proxy recebe a credencial opaca e mantém o JWT em memória. A sessão de demonstração dura 120 s: atualizar a página e repetir login se expirar. Terminar sessão invalida o cookie. Uma transferência admitida pode concluir após a expiração; novos pedidos exigem token válido.

A password indicada é pública e serve apenas para a demonstração local. `prepareDemo` gera privadas e passwords dos keystores em `runtime/demo/`, ignorado pelo Git, e preserva uma PKI existente. O serviço `enroll` regista Alice pela API ADMIN no primeiro arranque e depois preserva a conta; terminar com código 0 é esperado. A SQLite persiste no volume `auth-data`. Não apagar a PKI mantendo essa base de dados: os registos estão associados às chaves emitidas.

## Logs, gestão e paragem

```sh
docker compose logs -f auth-server proxy stream-server
```

Os logs mostram validação de certificados/assinaturas, autenticação/JWT, negociação/Finished e métricas por resposta/range. Ctrl+C neste acompanhamento só termina os logs.

Para testar uma recusa, fazer novo login com uma password errada: o cliente mostra `AUTH_DENIED` e o browser não é ativado. Três falhas de password autenticadas pelo USER bloqueiam a conta; login correto intermédio limpa o contador. Consultar e desbloquear:

```sh
docker compose run --rm admin
docker compose run --rm admin admin /app/pki https://auth-server:8443 unblock alice@example.test
```

Parar os serviços preservando os dados:

```sh
docker compose down
```

Nos arranques seguintes, `docker compose up` é suficiente. Depois de alterar código, usar `--build`. É possível arrancar em segundo plano com `docker compose up -d --build`.

## Testes

Regressão sem Docker:

```sh
./gradlew test
```

Resultado validado: **212 testes**, sem falhas/erros/skips. Relatório HTML em `build/reports/tests/test/index.html`. Inclui os dois testes de recuperação de workers perante clientes lentos.

Avaliação completa, com serviços Docker separados:

```sh
./scripts/evaluate.sh
```

Resultado de referência: **56/56 verificações, 18 downloads completos com SHA-256 correto e oito ataques ativos rejeitados**. Inclui replay, tokens inválidos, bloqueio/desbloqueio, persistência após restart, alteração de assinatura/ciphertext, repetição, reordenação, omissão e truncação. Os oito ataques ativos ao stream usam AES-256-GCM; as três suites têm downloads positivos e testes nativos adicionais. Nenhum ataque deve produzir uma transferência completa; blocos anteriores válidos podem já ter sido entregues.

O script gera resultados em `docs/evaluation/` (ignorado): `run-status.txt`, `results-summary.md`, CSV e logs. Só apresentar sucesso quando a execução terminar em `PASS`. Usa o projeto Docker `ssc-wa2-evaluation`, AS18443 e origens18082/18083/18084, com dados próprios em `runtime/evaluation/`; pode coexistir com a demonstração normal. Não executar duas avaliações simultaneamente. Os containers ficam ativos após o script. Para os parar:

```sh
source scripts/evaluation-env.sh
docker compose -p ssc-wa2-evaluation -f compose.wa2.yaml --profile evaluation down
```

Usar este último comando no terminal de avaliação; as variáveis exportadas destinam-se a esse projeto. Não usar `down -v` se quiser preservar a base de dados.

## Organização e relatórios

| Caminho | Conteúdo |
|---|---|
| `src/main/kotlin/ssc/auth/` | Identidades, credenciais, API AS, autenticação, tokens e sessão browser. |
| `src/main/kotlin/ssc/protocol/handshake/wa2/` | Suites, ECDHE, HKDF e handshake certificado. |
| `src/main/kotlin/ssc/streaming/` | Integração autenticada e watchdog de ligações lentas. |
| Restantes packages `ssc/` | Componentes WA1 reutilizados: codecs, criptografia, media e métricas. |
| `src/test/` | Regressão, integração e injeção de ataques. |
| `compose.yaml`, `compose.wa2.yaml` | Arranque WA2 e perfil de avaliação. |
| `config/wa2-nginx.conf` | Encaminhamento HTTP local, sem autenticação/criptografia de aplicação. |
| `media/` | Dois MP4 da demonstração original. |
| `docs/` | Relatórios PDF WA1 e WA2. |

Relatórios: [WA1](docs/79264-WA1-Report.pdf) e [WA2](docs/79264-WA2-Report.pdf).

A base WA1 mantém comandos/perfis e testes separados; `compose.wa1.yaml` preserva o seu arranque e `config/profiles/` contém os exemplos usados também pela regressão. O percurso WA2 não usa PSK nem faz fallback para WA1. Os detalhes do protocolo, a relação com os laboratórios e os limites de FS, revogação, DoS e medições estão no relatório WA2.
