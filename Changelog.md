### v3.0.0

- [2020.07.20] First stable release for the phpMussel v3 CLI handler.

__*Why "v3.0.0" instead of "v1.0.0?"*__ Prior to phpMussel v3, the "phpMussel Core", "phpMussel CLI-mode", "phpMussel Front-End", and "phpMussel Uploads Handler" ("phpMussel Web") were all bundled together as a single repository (phpMussel/phpMussel). Since phpMussel v3, these each all have their own, separate repositories. I've opted to start releases at this repository (phpMussel/CLI) at *v3.0.0*, in order to avoid confusion with previous versions of the "phpMussel CLI-mode" which exist outside this repository.

### v3.1.0

- [2020.12.04]: Maintenance release (dependencies update, repository cleanup, etc).

### v3.1.1

- [2021.01.10]: Separated the code for performing outbound requests through cURL out to its own independent class.

### v3.1.2

#### Bugs fixed.
- [2022.03.24]: Fixed a bottleneck in the scan process caused by the readFileBlocks method (phpMussel/phpMussel#231).

### v3.1.3

- [2022.08.18]: Added L10N for Persian/Farsi, Hebrew, Malay, and Ukrainian.
- [2022.08.23]: Added some limited homoglyph support for some CLI commands.

### v3.1.4

- [2022.11.20]: Avoid packaging unnecessary files into dist.

### v3.1.5

- [2023.04.30]: Added L10N for Bulgarian, Czech, and Punjabi.

### v3.2.0

- [2023.09.04]: Added colouration to phpMussel's CLI mode. Added L10N for Afrikaans and Romanian.

### v3.2.1

- [2022.11.22]: Maintenance release.

### v3.3.0

- [2023.12.01]: Improved escaping.
- [2024.03.14~15]: Added L10N for Bosnian, Catalan, Galician, Gujarati, Croatian, and Serbian.

### v3.3.1

- [2024.07.02]: Merged zh and zh-TW L10N, and dropped region designations (e.g., CN, TW) in favour of script designations (e.g., Hans, Hant).
- [2024.09.02]: Code-style patch.

### v3.4.0

#### Bugs fixed.
- [2024.10.15]: Parameters containing spaces weren't being parsed correctly by the recursiveCommand method; Fixed.

#### Other changes.
- [2024.10.15]: Added the ability to add special, optional flags after the parameter when using the scan command, with the intent to modify scan behaviour. The scanner can now also return data specific to those flags back to CLI.

### v3.4.1

- [2024.11.06]: Added PHP 8.4 to workflows.
- [2024.11.06]: Improved command parameter quoting.
- [2025.01.21]: Added L10N for Marathi and Malayalam.

### v3.5.0

- [2025.03.29]: Reworked some of the CLI mode L10N and added a command to get information about files.

### v3.6.0

- [2025.10.07]: Added support for NO_COLOR.
- [2025.11.02]: Some minor refactoring.
- [2025.11.21]: Added PHP 8.5 to workflows.

### v3.6.1

- [2026.11.08]: Added PHP 8.6 to workflows.

### v3.6.2

- [2026.12.07]: Maintenance release.
