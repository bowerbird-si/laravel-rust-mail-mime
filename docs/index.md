# laravel-rust-mail-mime

Rust port of [`zbateson/mail-mime-parser`](https://github.com/zbateson/mail-mime-parser): streaming MIME email parser and message editor for Laravel for Rust.

It parses RFC 5322 headers, RFC 2047 encoded words, RFC 2231 parameters, multipart MIME trees, UUEncoded attachments, transfer encodings, and character sets, and integrates incoming mail parsing with Laravel HTTP requests and storage disks.

| If you want to… | Read |
| --- | --- |
| Install the package and parse your first email | [Getting started](getting-started.md) |
| Work with headers, multipart trees, charsets, and message editing | [Headers, parts, and editing](headers-and-parts.md) |
| Configure resource limits, fallback charsets, and storage defaults | [Configuration](configuration.md) |
| Follow end-to-end recipes for requests, storage disks, and signed mail | [Cookbook](cookbook.md) |
| Map PHP classes, methods, and differences to Rust | [Migrating from PHP](migrating-from-php.md) |
| Diagnose size-limit, charset, header-validation, or path errors | [Troubleshooting](troubleshooting.md) |
| Review trust boundaries, parser limits, filename sanitisation, and fuzzing | [Security](security.md) |

See the [README](../README.md#differences-from-php) for a summary of every deliberate difference from PHP.

Community package, not affiliated with Laravel.
