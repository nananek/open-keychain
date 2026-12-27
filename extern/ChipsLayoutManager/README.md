# ChipsLayoutManager (vendored)

Vendored copy of [Oleg-Beloy/ChipsLayoutManager](https://github.com/Oleg-Beloy/ChipsLayoutManager)
(formerly `BelooS/ChipsLayoutManager`) at tag `v0.3.7`
(commit `af33b9c747119f266aeaf5ddafdc1d34a9e3c900`), licensed under Apache-2.0
(see `LICENSE`).

The original `com.beloo.widget:ChipsLayoutManager:0.3.7@aar` artifact was only
published to JCenter and is no longer available.

Local changes from upstream:

- Migrated `android.support.*` imports to AndroidX (`androidx.annotation`,
  `androidx.core`, `androidx.recyclerview`).
- Replaced the old Gradle/Bintray build with an Android library module compatible
  with the repository's AGP 8 / compileSdk 34 setup.
- Removed the package attribute from `AndroidManifest.xml` (namespace moved to
  `build.gradle`).
