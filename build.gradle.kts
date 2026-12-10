plugins {
    kotlin("jvm") version "2.3.10"
    application
}

group = "ssc"
version = "1.0-SNAPSHOT"

repositories {
    mavenCentral()
}

dependencies {
    // Same provider family as Lab 4.2 (Argon2id) and Lab 5 (ECIES).
    implementation("org.bouncycastle:bcprov-jdk18on:1.86")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.86")
    implementation("org.xerial:sqlite-jdbc:3.54.1.0")
    implementation("com.nimbusds:nimbus-jose-jwt:10.11")
    testImplementation(kotlin("test"))
}

kotlin {
    jvmToolchain(21)
}

tasks.test {
    useJUnitPlatform()
    // Keep temporary test identities/media inside this project's generated area.
    val testTemp = layout.buildDirectory.dir("tmp/test").get().asFile
    systemProperty("java.io.tmpdir", testTemp.absolutePath)
    doFirst { testTemp.mkdirs() }
}

application {
    mainClass.set("ssc.MainKt")
}

// Evaluation uses separate Docker services; it is deliberately not part of the ordinary test run.
tasks.test { exclude("**/ContainerEvaluationTest.class") }

tasks.register<JavaExec>("prepareEvaluation") {
    dependsOn(tasks.testClasses)
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass.set("ssc.evaluation.PrepareEvaluation")
}

tasks.register<Test>("evaluateContainers") {
    dependsOn(tasks.testClasses)
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform()
    include("**/ContainerEvaluationTest.class")
    systemProperty("java.io.tmpdir", layout.buildDirectory.dir("tmp/test").get().asFile.absolutePath)
    outputs.upToDateWhen { false }
    testLogging { events("passed", "failed"); showStandardStreams = true }
}

// One-time local demo provisioning; normal service startup is docker compose up.
tasks.register<JavaExec>("prepareDemo") {
    dependsOn(tasks.testClasses)
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass.set("ssc.evaluation.PrepareEvaluation")
    args("runtime/demo", "--demo")
}
