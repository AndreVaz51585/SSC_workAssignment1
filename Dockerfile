FROM eclipse-temurin:21-jdk-jammy AS build
WORKDIR /workspace

COPY gradlew gradle.properties settings.gradle.kts build.gradle.kts ./
COPY gradle ./gradle
COPY src/main ./src/main
RUN chmod +x gradlew
RUN --mount=type=cache,target=/root/.gradle ./gradlew --no-daemon installDist --console=plain
# Keep the JNI library in a read-only image layer; /tmp may remain non-executable.
ARG TARGETARCH
RUN case "$TARGETARCH" in arm64) sqlite_arch=aarch64 ;; amd64) sqlite_arch=x86_64 ;; *) exit 1 ;; esac && \
    mkdir -p /workspace/native && cd /workspace/native && \
    jar xf /workspace/build/install/SSC_workAssignment/lib/sqlite-jdbc-3.54.1.0.jar "org/sqlite/native/Linux/$sqlite_arch/libsqlitejdbc.so" && \
    cp "org/sqlite/native/Linux/$sqlite_arch/libsqlitejdbc.so" /workspace/libsqlitejdbc.so

FROM eclipse-temurin:21-jre-jammy
WORKDIR /app
COPY --from=build /workspace/build/install/SSC_workAssignment/ ./
COPY --from=build /workspace/libsqlitejdbc.so /app/native/libsqlitejdbc.so
ENV JAVA_OPTS="-Dorg.sqlite.lib.path=/app/native"
RUN mkdir -p /app/config /app/media

ENTRYPOINT ["/app/bin/SSC_workAssignment"]
