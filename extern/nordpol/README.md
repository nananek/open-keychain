# nordpol (vendored)

Vendored copy of [fidesmo/nordpol](https://github.com/fidesmo/nordpol) at tag
`v0.1.22` (commit `5e74221007a005953e13fadb5ae12052ccb3e4e7`), licensed under
MIT (see `LICENSE`).

The original `com.fidesmo:nordpol-android:0.1.22` artifact was only published to
JCenter and is no longer available.

Local changes from upstream:

- Combined the upstream `core` and `android` Java sources and Android resources
  into a single Android library module.
- Replaced the sbt build with a Gradle module compatible with the repository's
  AGP 8 / compileSdk 34 setup.
- Removed the package attribute from `AndroidManifest.xml` (namespace moved to
  `build.gradle`).
