<?php
/**
 * This file is a part of the phpMussel\CLI package.
 * Homepage: https://phpmussel.github.io/
 *
 * PHPMUSSEL COPYRIGHT 2013 AND BEYOND BY THE PHPMUSSEL TEAM.
 *
 * License: GNU/GPLv2
 * @see LICENSE.txt
 *
 * This file: CLI handler (last modified: 2026.11.29).
 */

namespace phpMussel\CLI;

class CLI
{
    /**
     * @var string phpMussel CLI version number (SemVer).
     */
    public $CLIVersion = '3.6.2';

    /**
     * @var \phpMussel\Core\Loader The instantiated loader object.
     */
    private $Loader;

    /**
     * @var \phpMussel\Core\Scanner The instantiated scanner object.
     */
    private $Scanner;

    /**
     * @var string The path to the core L10N files.
     */
    private $L10NPath = __DIR__ . \DIRECTORY_SEPARATOR . '..' . \DIRECTORY_SEPARATOR . 'l10n' . \DIRECTORY_SEPARATOR;

    /**
     * @var string Used by some CLI functionality.
     */
    private $LastAlgo = '';

    /**
     * Construct the CLI instance.
     *
     * @param \phpMussel\Core\Loader $Loader The instantiated loader object, passed by reference.
     * @param \phpMussel\Core\Scanner $Scanner The instantiated scanner object, passed by reference.
     * @return void
     */
    public function __construct(\phpMussel\Core\Loader &$Loader, \phpMussel\Core\Scanner &$Scanner)
    {
        /** Link the loader to this instance. */
        $this->Loader = &$Loader;

        /** Link the scanner to this instance. */
        $this->Scanner = &$Scanner;
        $this->Scanner->CalledFrom = 'CLI';

        /** Load phpMussel CLI handler L10N data. */
        $this->Loader->loadL10N($this->L10NPath);

        /** Maintenance mode is enabled. Exit early. */
        if ($this->Loader->Configuration['core']['maintenance_mode']) {
            return;
        }

        /**
         * Display scan progress.
         *
         * @param string $Data Not used.
         * @return true
         */
        $this->Loader->Events->addHandler('countersChanged', function (string $Data = ''): bool {
            if ($this->Loader->InstanceCache['ThisScanDone'] === $this->Loader->InstanceCache['ThisScanTotal']) {
                echo "\r";
                return true;
            }
            echo \sprintf(
                "\r%d/%d %s ...",
                $this->Loader->InstanceCache['ThisScanDone'],
                $this->Loader->InstanceCache['ThisScanTotal'],
                $this->Loader->L10N->getString('response.Complete')
            );
            return true;
        });

        /** Echo the ASCII header art and CLI-mode information. */
        echo $this->Scanner->cliColour("\033[0;33m") . \sprintf($this->Loader->L10N->getString('cli_ln1'), \PHP_VERSION, $this->Loader->ScriptVersion, $this->CLIVersion) . "\n\n" . $this->Loader->L10N->getString('cli_ln2') . "\n\n" . $this->Loader->L10N->getString('cli_ln3');

        /** Open STDIN. */
        $Handle = \fopen('php://stdin', 'rb');

        /** This repeats until the client exits ("quit", "q", "exit", etc). */
        while (true) {
            /** Set CLI process title. */
            if (\function_exists('cli_set_process_title')) {
                \cli_set_process_title($this->Loader->ScriptIdent);
            }

            /** Echo the CLI-mode prompt. */
            echo "\n\n" . $this->Scanner->cliColour("\033[0;92m") . '>>' . $this->Scanner->cliColour("\033[0m") . " ";

            /** Wait for user input. */
            $Clean = \trim(fgets($Handle));

            /** Set CLI process title with "working" notice. */
            if (\function_exists('cli_set_process_title')) {
                \cli_set_process_title($this->Loader->ScriptIdent . ' - ' . $this->Loader->L10N->getString('In progress') . '...');
            }

            /** Fetch the command. */
            $CommandNatural = $this->Loader->substrBeforeFirst($Clean, ' ') ?: $Clean;
            $Command = \strtolower($CommandNatural);

            /** Exit CLI-mode. */
            if (\preg_match('~^(?:(?:[Qq]|ԛ)(?:[Uu][Ii][Tt])?|[Ee][Xx][Ii][Tt])$~', $CommandNatural)) {
                break;
            }

            // Yellow.
            echo $this->Scanner->cliColour("\033[0;33m");

            /** Generate a hash signature using a file or directory. */
            if (\substr($Command, 0, 10) === 'hash_file:') {
                $this->LastAlgo = \substr($Command, 10);
                echo "\n" . $this->hashFile($Clean);
                continue;
            }

            /** Generate a CoEx signature using a file. */
            if ($Command === 'coex_file') {
                echo "\n" . $this->coexFile($Clean);
                continue;
            }

            /** Fetch PE metadata. */
            if ($Command === 'pe_meta') {
                echo "\n" . $this->peMeta($Clean);
                continue;
            }

            /** Generate a hash signature using a string. */
            if (\substr($Command, 0, 5) === 'hash:') {
                $this->LastAlgo = \substr($Command, 5);
                if (\in_array($this->LastAlgo, \hash_algos())) {
                    $TargetData = \substr($Clean, \strlen($Command) + 1);
                    echo "\n" . \hash($this->LastAlgo, $TargetData) . ':' . \strlen($TargetData) . ':' . $this->Loader->L10N->getString('YOUR SIGNATURE NAME') . "\n";
                } else {
                    echo "\n" . $this->Loader->L10N->getString('Specified algorithm isn_t supported') . "\n";
                }
                continue;
            }

            /** Generate a URL scanner signature from a URL. */
            if (\preg_match('~^(?:[Uu]|υ)$~', $CommandNatural) || $Command === 'url_sig') {
                echo "\n";
                $Clean = $this->Scanner->normalise(\substr($Clean, \strlen($Command) + 1));
                $URL = ['AvoidMe' => '', 'ForThis' => ''];
                if (
                    !\preg_match_all('/(data|file|https?|ftps?|sftp|ss[hl]):\/\/(www\d{0,3}\.)?([\da-z.-]{1,512})/i', $Clean, $URL['domain']) ||
                    !\preg_match_all('/(data|file|https?|ftps?|sftp|ss[hl]):\/\/(www\d{0,3}\.)?([\!\#\$\&-;\=\?\@-\[\]_a-z~]{1,4000})/i', $Clean, $URL['url'])
                ) {
                    echo $this->Loader->L10N->getString('Invalid URL') . "\n";
                    continue;
                }
                echo 'DOMAIN:' . \hash('md5', $URL['domain'][3][0]) . ':' . \strlen($URL['domain'][3][0]) . ':' . $this->Loader->L10N->getString('YOUR SIGNATURE NAME') . "\n";
                $URL['ForThis'] = \hash('md5', $URL['url'][3][0]) . ':' . \strlen($URL['url'][3][0]);
                $URL['AvoidMe'] .= ',' . $URL['ForThis'] . ',';
                echo 'URL:' . $URL['ForThis'] . ':' . $this->Loader->L10N->getString('YOUR SIGNATURE NAME') . "\n";
                if (\preg_match('/[^\da-z.-]$/i', $URL['url'][3][0])) {
                    $URL['x'] = \preg_replace('/[^\da-z.-]+$/i', '', $URL['url'][3][0]);
                    $URL['ForThis'] = \hash('md5', $URL['x']) . ':' . \strlen($URL['x']);
                    if (\strpos($URL['AvoidMe'], $URL['ForThis']) === false) {
                        $URL['AvoidMe'] .= ',' . $URL['ForThis'] . ',';
                        echo 'URL:' . $URL['ForThis'] . ':' . $this->Loader->L10N->getString('YOUR SIGNATURE NAME') . "\n";
                    }
                }
                if (\strpos($URL['url'][3][0], '?') !== false) {
                    $URL['x'] = $this->Loader->substrBeforeFirst($URL['url'][3][0], '?');
                    $URL['ForThis'] = \hash('md5', $URL['x']) . ':' . \strlen($URL['x']);
                    if (\strpos($URL['AvoidMe'], $URL['ForThis']) === false) {
                        $URL['AvoidMe'] .= ',' . $URL['ForThis'] . ',';
                        echo 'URL:' . $URL['ForThis'] . ':' . $this->Loader->L10N->getString('YOUR SIGNATURE NAME') . "\n";
                    }
                    $URL['x'] = $this->Loader->substrAfterFirst($URL['url'][3][0], '?');
                    $URL['ForThis'] = \hash('md5', $URL['x']) . ':' . \strlen($URL['x']);
                    if (
                        \strpos($URL['AvoidMe'], $URL['ForThis']) === false &&
                        $URL['ForThis'] !== 'd41d8cd98f00b204e9800998ecf8427e:0'
                    ) {
                        $URL['AvoidMe'] .= ',' . $URL['ForThis'] . ',';
                        echo 'QUERY:' . $URL['ForThis'] . ':' . $this->Loader->L10N->getString('YOUR SIGNATURE NAME') . "\n";
                    }
                }
                unset($URL);
                continue;
            }

            /** Generate a CoEx signature using a string. */
            if (\preg_match('~^(?:[Cc]|Ϲ|ϲ|С|с)(?:[Oo]|Ο|ο|О|о)(?:[Ee]|Е|е)(?:[Xx]|Х|х)$~', $CommandNatural)) {
                $TargetData = \substr($Clean, \strlen($Command) + 1);
                echo \sprintf(
                    "\n\$sha256:%s;\$StringLength:%d;%s\n",
                    \hash('sha256', $TargetData),
                    \strlen($TargetData),
                    $this->Loader->L10N->getString('YOUR SIGNATURE NAME')
                );
                continue;
            }

            /** Convert a binary string to a hexadecimal. */
            if (\preg_match('~^(?:[Hh][Ee][Xx]_[Ee][Nn][Cc][Oo][Dd][Ee]|[Xx]|Х|х)$~', $CommandNatural)) {
                $TargetData = \substr($Clean, \strlen($Command) + 1);
                echo "\n" . \bin2hex($TargetData) . "\n";
                continue;
            }

            /** Convert a hexadecimal to a binary string. */
            if ($Command === 'hex_decode') {
                $TargetData = \substr($Clean, \strlen($Command) + 1);
                echo "\n" . ($this->Loader->hexSafe($TargetData) ?: $this->Loader->L10N->getString('response.Invalid data')) . "\n";
                continue;
            }

            /** Convert a binary string to a base64 string. */
            if ($Command === 'base64_encode' || $Command === 'b') {
                $TargetData = \substr($Clean, \strlen($Command) + 1);
                echo "\n" . \base64_encode($TargetData) . "\n";
                continue;
            }

            /** Convert a base64 string to a binary string. */
            if ($Command === 'base64_decode') {
                $TargetData = \substr($Clean, \strlen($Command) + 1);
                echo "\n" . (\base64_decode($TargetData) ?: $this->Loader->L10N->getString('response.Invalid data')) . "\n";
                continue;
            }

            /** Scan a file or directory. */
            if (\preg_match('~^(?:[Ss][Cc][Aa][Nn]|[Ss]|Ѕ|ѕ)$~', $CommandNatural)) {
                $TargetData = \substr($Clean, \strlen($Command) + 1);
                if (\preg_match('~ --([A-Za-z]{2})$~', $TargetData, $Matches)) {
                    $TargetData = \substr($TargetData, 0, -5);
                    $this->Loader->InstanceCache[$Matches[1]] = true;
                }
                if (\preg_match('~^(["\'])(.+)\1$~', $TargetData, $Matches)) {
                    $TargetData = $Matches[2];
                }
                echo "\n" . $this->Scanner->scan($TargetData) . "\n";
                if (isset($this->Loader->InstanceCache['Print after CLI scan']) && $this->Loader->InstanceCache['Print after CLI scan'] !== '') {
                    echo "\n" . $this->Loader->InstanceCache['Print after CLI scan'] . "\n";
                    $this->Loader->InstanceCache['Print after CLI scan'] = '';
                }
                continue;
            }

            /** Print the command list. */
            if (\preg_match('~^(?:[Cc]|Ϲ|ϲ|С|с)$~', $CommandNatural)) {
                echo "\n" . $this->Loader->L10N->getString('cli_commands');
                continue;
            }

            /** Print a list of supported algorithms. */
            if (\preg_match('~^(?:[Aa]|Α|α|А|а)$~', $CommandNatural) || $Command === 'algo') {
                echo "\n";
                $Algos = \hash_algos();
                $Pos = 1;
                foreach ($Algos as $Algo) {
                    if ($Pos === 1) {
                        echo ' ';
                    }
                    echo $Algo;
                    $Pos += 16;
                    if ($Pos < 76) {
                        echo \str_repeat(' ', 16 - \strlen($Algo));
                    } else {
                        $Pos = 1;
                        echo "\n";
                    }
                }
                echo "\n";
                unset($Algo, $Pos, $Algos);
                continue;
            }

            /** Get information about files. */
            if (\preg_match('~^(?:[Ii]|İ|Ι|ι|І|і)$~', $CommandNatural)) {
                $TargetData = \substr($Clean, \strlen($Command) + 1);
                if (\preg_match('~^(["\'])(.+)\1$~', $TargetData, $Matches)) {
                    $TargetData = $Matches[2];
                }
                if (\is_file($TargetData) && \is_readable($TargetData)) {
                    $Files = [$TargetData];
                } elseif (\is_dir($TargetData)) {
                    $Files = $this->Scanner->directoryRecursiveList($TargetData);
                    foreach ($Files as &$File) {
                        $File = $TargetData . $File;
                    }
                } else {
                    echo "\n" . $this->Loader->L10N->getString('response.Invalid file') . "\n";
                    continue;
                }
                $Primary = \substr($this->Loader->L10NAccepted, 0, 2);
                if ($Primary === 'zh') {
                    $NumberFormatter = new \Maikuolan\Common\NumberFormatter('China-1');
                } elseif (\preg_match('~bn|gu|hi|m[lr]|[pt]a|ur~', $Primary)) {
                    $NumberFormatter = new \Maikuolan\Common\NumberFormatter('India-1');
                } else {
                    $NumberFormatter = new \Maikuolan\Common\NumberFormatter();
                }
                $Scale = ['field.size.bytes', 'field.size.KB', 'field.size.MB', 'field.size.GB', 'field.size.TB', 'field.size.PB'];
                foreach ($Files as $File) {
                    if (!\is_file($File) || !\is_readable($File)) {
                        continue;
                    }
                    $Data = $this->Loader->readFile($File);
                    echo "\n" . $this->Loader->L10N->getString('Filename') . ' ' . $File . "\n";
                    $Size = \strlen($Data);
                    $Iterate = 0;
                    while ($Size > 1024) {
                        $Size /= 1024;
                        $Iterate++;
                        if ($Iterate > 4) {
                            break;
                        }
                    }
                    $Size = $NumberFormatter->format($Size, ($Iterate === 0) ? 0 : 2) . ' ' . $this->Loader->L10N->getPlural($Size, $Scale[$Iterate]);
                    echo $this->Loader->L10N->getString('field.size.Total size') . ' ' . $Size . "\n";
                    $Entropy = $NumberFormatter->format($this->Loader->Demojibakefier->shannonEntropy($Data), 4);
                    $Percent = ($Entropy / 8) * 100;
                    $Percent = $NumberFormatter->format($Percent > 100 ? 100 : ($Percent < 0 ? 0 : $Percent), 2) . '%';
                    echo $this->Loader->L10N->getString('Entropy') . ' ' . $Entropy . ' (' . $Percent . ")\n";
                    $LastModified = \date('c', \filemtime($File) ?: 0);
                    echo $this->Loader->L10N->getString('Last modified') . ' ' . $LastModified . "\n";
                }
                unset($LastModified, $Percent, $Entropy, $Iterate, $Size, $Data, $File, $Scale, $NumberFormatter, $Primary, $Files);
                continue;
            }

            /** Bad command notice. */
            echo "\n" . $this->Loader->L10N->getString('I don_t understand that command, sorry') . "\n";
        }
    }

    /**
     * Runs CLI-mode commands recursively.
     *
     * @param string $Command Command with parameters for the action to be taken.
     * @param callable $Callable The callback to execute.
     * @return string Returnable data to be echoed to the CLI output.
     */
    public function recursiveCommand(string $Command, callable $Callable): string
    {
        if (\preg_match('~^([^ "]+) (["\'])(.+)\2$~', $Command, $Matches)) {
            $Command = $Matches[1];
            $Params = $Matches[3];
        } else {
            [$Command, $Params] = \strpos($Command, ' ') === false ? [$Command, ''] : \explode(' ', $Command, 2);
        }
        if (\is_dir($Params)) {
            if (!\is_readable($Params)) {
                return \sprintf($this->Loader->L10N->getString('response.Failed to access %s'), $Params) . "\n";
            }
            $Decal = [':-) - (-:', ':-) \\ (-:', ':-) | (-:', ':-) / (-:'];
            $Frame = 0;
            $Params = realpath($Params);
            $List = $this->Scanner->directoryRecursiveList($Params);
            $Returnable = '';
            foreach ($List as $Item) {
                echo "\r" . $Decal[$Frame];
                $Returnable .= \is_file($Params . $Item) ? $Callable($Params . $Item) : \sprintf($this->Loader->L10N->getString('%s is not a file or directory'), $Params . $Item) . "\n";
                $Frame = $Frame < 3 ? $Frame + 1 : 0;
            }
            echo "\r         ";
            return $Returnable;
        }
        return \is_file($Params) || \filter_var($Params, \FILTER_VALIDATE_URL) ? $Callable($Params) : \sprintf($this->Loader->L10N->getString('%s is not a file or directory'), $Params) . "\n";
    }

    /**
     * Generate PE metadata signatures.
     *
     * @param string $File The file to generate signatures from.
     * @return string The generated signatures.
     */
    private function peMeta(string $File): string
    {
        return $this->recursiveCommand($File, function ($Params) {
            $Data = $this->Loader->readFile($Params);
            $Returnable = '';
            if (\substr($Data, 0, 2) !== 'MZ') {
                return $this->Loader->L10N->getString('Not a valid PE file') . "\n";
            }
            $PELength = \strlen($Data);
            $Offset = $this->Loader->unpackSafe('S', \substr($Data, 60, 4));
            $Offset = $Offset[1];
            while (true) {
                $Valid = true;
                if ($Offset < 1 || $Offset > 16384 || $Offset > $PELength) {
                    $Valid = false;
                    break;
                }
                $Magic = \substr($Data, $Offset, 2);
                if ($Magic !== 'PE') {
                    $Valid = false;
                    break;
                }
                $Proc = $this->Loader->unpackSafe('S', \substr($Data, $Offset + 4, 2));
                $Proc = $Proc[1];
                if ($Proc != 0x14c && $Proc != 0x8664) {
                    $Valid = false;
                    break;
                }
                $NumberOfSections = $this->Loader->unpackSafe('S', \substr($Data, $Offset + 6, 2));
                $NumberOfSections = $NumberOfSections[1];
                if ($NumberOfSections < 1 || $NumberOfSections > 40) {
                    $Valid = false;
                }
                break;
            }
            if (!$Valid) {
                return $this->Loader->L10N->getString('Not a valid PE file') . "\n";
            }
            $OptHdrSize = $this->Loader->unpackSafe('S', \substr($Data, $Offset + 20, 2));
            $OptHdrSize = $OptHdrSize[1];
            $Returnable .= $this->Loader->L10N->getString('PE Sections') . "\n";
            for ($PECaret = 0; $PECaret < $NumberOfSections; $PECaret++) {
                $SectionHead = \substr($Data, $Offset + 24 + $OptHdrSize + ($PECaret * 40), $NumberOfSections * 40);
                $SectionName = \str_ireplace("\0", '', \substr($SectionHead, 0, 8));
                $VirtualSize = $this->Loader->unpackSafe('S', \substr($SectionHead, 8, 4));
                $VirtualSize = $VirtualSize[1];
                $VirtualAddress = $this->Loader->unpackSafe('S', \substr($SectionHead, 12, 4));
                $VirtualAddress = $VirtualAddress[1];
                $SizeOfRawData = $this->Loader->unpackSafe('S', \substr($SectionHead, 16, 4));
                $SizeOfRawData = $SizeOfRawData[1];
                $PointerToRawData = $this->Loader->unpackSafe('S', \substr($SectionHead, 20, 4));
                $PointerToRawData = $PointerToRawData[1];
                $SectionData = \substr($Data, $PointerToRawData, $SizeOfRawData);
                $SHA256 = \hash('sha256', $SectionData);
                $Returnable .= $SizeOfRawData . ':' . $SHA256 . ':' . $SectionName . "\n";
            }
            $Returnable .= "\n";
            if (\strpos($Data, "V\0a\0r\0F\0i\0l\0e\0I\0n\0f\0o\0\0\0\0\0\x24") !== false) {
                $PEParts = $this->Loader->substrAfterLast($Data, "V\0a\0r\0F\0i\0l\0e\0I\0n\0f\0o\0\0\0\0\0\x24");
                foreach ([
                    ["F\0i\0l\0e\0D\0e\0s\0c\0r\0i\0p\0t\0i\0o\0n\0\0\0", 'PEFileDescription'],
                    ["F\0i\0l\0e\0V\0e\0r\0s\0i\0o\0n\0\0\0", 'PEFileVersion'],
                    ["P\0r\0o\0d\0u\0c\0t\0N\0a\0m\0e\0\0\0", 'PEProductName'],
                    ["P\0r\0o\0d\0u\0c\0t\0V\0e\0r\0s\0i\0o\0n\0\0\0", 'PEProductVersion'],
                    ["L\0e\0g\0a\0l\0C\0o\0p\0y\0r\0i\0g\0h\0t\0\0\0", 'PECopyright'],
                    ["O\0r\0i\0g\0i\0n\0a\0l\0F\0i\0l\0e\0n\0a\0m\0e\0\0\0", 'PEOriginalFilename'],
                    ["C\0o\0m\0p\0a\0n\0y\0N\0a\0m\0e\0\0\0", 'PECompanyName'],
                ] as $PEVars) {
                    if (\strpos($PEParts, $PEVars[0]) !== false && (
                        $ThisPEData = \trim(\str_ireplace("\0", '', $this->Loader->substrBeforeFirst(
                            $this->Loader->substrAfterLast($PEParts, $PEVars[0]),
                            "\0\0\0"
                        )))
                    )) {
                        $Returnable .= \sprintf(
                            "\$%s:%s:%d:%s\n",
                            $PEVars[1],
                            \hash('sha256', $ThisPEData),
                            \strlen($ThisPEData),
                            $this->Loader->L10N->getString('YOUR SIGNATURE NAME')
                        );
                    }
                }
            }
            return $Returnable;
        });
    }

    /**
     * Generate a "complex extended signature".
     *
     * @param string $Clean The file's given path.
     * @return string The generated signature.
     */
    private function coexFile(string $Clean): string
    {
        return $this->recursiveCommand($Clean, function ($Params) {
            if (\filter_var($Params, \FILTER_VALIDATE_URL)) {
                $Data = $this->Loader->Request->request($Params);
            } elseif (\is_file($Params) && \is_readable($Params)) {
                $Data = $this->Loader->readFile($Params);
            }
            if (empty($Data)) {
                return $this->Loader->L10N->getString('response.Invalid data') . "\n";
            }
            return \sprintf(
                "\$sha256:%s;\$StringLength:%d;%s\n",
                \hash('sha256', $Data),
                \strlen($Data),
                $this->Loader->L10N->getString('YOUR SIGNATURE NAME')
            );
        });
    }

    /**
     * Generate a "complex extended signature".
     *
     * @param string $Clean The file's given path.
     * @return string The generated signature.
     */
    private function hashFile(string $Clean): string
    {
        if (\in_array($this->LastAlgo, \hash_algos())) {
            return $this->recursiveCommand($Clean, function ($Params) {
                if (\filter_var($Params, \FILTER_VALIDATE_URL)) {
                    $Data = $this->Loader->Request->request($Params);
                } elseif (\is_file($Params) && \is_readable($Params)) {
                    $Data = $this->Loader->readFile($Params);
                }
                if (empty($Data)) {
                    return $this->Loader->L10N->getString('response.Invalid data') . "\n";
                }
                return \hash($this->LastAlgo, $Data) . ':' . \strlen($Data) . ':' . $this->Loader->L10N->getString('YOUR SIGNATURE NAME') . "\n";
            });
        }
        return $this->Loader->L10N->getString('Specified algorithm isn_t supported') . "\n";
    }
}
