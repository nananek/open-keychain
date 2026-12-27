# HtmlTextView (vendored)

Vendored copy of [SufficientlySecure/html-textview](https://github.com/SufficientlySecure/html-textview)
at tag `v3.1` (commit `2736a31eab9504122e55d2c9b78d1a5bf1e3404a`), licensed under
Apache-2.0 (see `LICENSE`).

The original `org.sufficientlysecure:html-textview:3.1` artifact was only
published to JCenter and is no longer available.

Local changes from upstream:

- Migrated `android.support.annotation.*` imports to `androidx.annotation.*`.
- Replaced the old Gradle/Bintray build with an Android library module compatible
  with the repository's AGP 8 / compileSdk 34 setup.
- Removed the package attribute from `AndroidManifest.xml` (namespace moved to
  `build.gradle`).
