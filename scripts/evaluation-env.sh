# Source from the checkout root. Paths point only to disposable runtime/evaluation data.
export PKI_DIR="$PWD/runtime/evaluation/pki"
export AS_KEYSTORE_PASSWORD_FILE="$PWD/runtime/evaluation/keystore.secret"
export STREAM_KEYSTORE_PASSWORD_FILE="$PWD/runtime/evaluation/keystore.secret"
export MEDIA_DIR="$PWD/media"
export AUTH_PORT=18443
export STREAM_PORT=18083
export AES128_PORT=18082
export CHACHA_PORT=18084
export STREAM_SUITES=TLS_AES_256_GCM_SHA384
export PROXY_KEYSTORE_PASSWORD_FILE="$PWD/runtime/evaluation/keystore.secret"
export USER_KEYSTORE_PASSWORD_FILE="$PWD/runtime/evaluation/keystore.secret"
export ADMIN_KEYSTORE_PASSWORD_FILE="$PWD/runtime/evaluation/keystore.secret"
export DEMO_ACCOUNT_PASSWORD_FILE="$PWD/runtime/evaluation/account.secret"
