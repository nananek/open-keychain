# FlexibleAdapter (vendored)

Vendored copy of [davideas/FlexibleAdapter](https://github.com/davideas/FlexibleAdapter)
at tag `5.1.0` (commit `4e9b8d3029c5d33ef6857949cfd816e51796a5ee`), licensed under
Apache-2.0 (see `LICENSE`). Only the core `flexible-adapter` module is included;
the unused `flexible-adapter-ui` and `flexible-adapter-livedata` modules are not.

The original `eu.davidea:flexible-adapter:5.1.0` artifact was published to
JCenter. The copy later mirrored to Maven Central was rebuilt with Java 21 /
Kotlin 2.2 and cannot be processed by the repository's AGP 8.1 Jetifier, so the
upstream source is built locally instead.

Local changes from upstream:

- Replaced the old Gradle/Bintray build with an Android library module compatible
  with the repository's AGP 8 / compileSdk 34 setup.
- Removed the package attribute from `AndroidManifest.xml` (namespace moved to
  `build.gradle`).
