# garmin-zig

<p align="center">
    <em>A Garmin Connect API client for Zig.</em>
</p>

<p align="center">
    <a href="build.zig.zon"><img alt="zig" src="https://img.shields.io/badge/zig-0.17.1%2B-blue.svg?style=flat-square"></a>
    <a href="LICENSE"><img alt="license" src="https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square"></a>
</p>

<p align="center">
    <a href="examples"><strong>Examples</strong></a>
</p>

<br>

garmin-zig provides access to activities, health data and training metrics. Garmin does not offer a public API for personal data. The client authenticates through Garmin's single sign-on (SSO) and supports multi-factor authentication. A command-line tool prints the data as JSON and downloads the original FIT files.
