plugins {
    kotlin("jvm") version "1.4.0"
}

val env = System.getenv()
val password = env["MAVEN_PASSWORD"] ?: "FAKEmavenPassword0000"

repositories {
    maven {
        url = uri("http://maven.vibeshop.invalid/releases")
        isAllowInsecureProtocol = true
        credentials {
            username = "deploy"
            password = password
        }
    }
}

dependencies {
    implementation("org.apache.httpcomponents:httpclient:4.3.6")
}
