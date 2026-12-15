<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Psr\Log\LogLevel;
use ZBateson\MailMimeParser\Header\AddressHeader;
use ZBateson\MailMimeParser\Header\DateHeader;
use ZBateson\MailMimeParser\Header\GenericHeader;
use ZBateson\MailMimeParser\Header\HeaderFactory;
use ZBateson\MailMimeParser\Header\IdHeader;
use ZBateson\MailMimeParser\Header\IHeader;
use ZBateson\MailMimeParser\Header\ParameterHeader;
use ZBateson\MailMimeParser\Header\ReceivedHeader;
use ZBateson\MailMimeParser\Header\SubjectHeader;
use ZBateson\MailMimeParser\IMessage;
use ZBateson\MailMimeParser\MailMimeParser;
use ZBateson\MailMimeParser\Message\Factory\IMimePartFactory;
use ZBateson\MailMimeParser\Message\IMessagePart;
use ZBateson\MailMimeParser\Message\IMimePart;
use ZBateson\MailMimeParser\Message\IUUEncodedPart;
use ZBateson\MailMimeParser\Message\MimePart;
use ZBateson\MailMimeParser\Message\PartFilter;

date_default_timezone_set('UTC');

$repoRoot = dirname(__DIR__, 2);
$casesDir = $repoRoot . '/conformance/cases';
$fixturesDir = $repoRoot . '/conformance/fixtures';

if (!is_dir($fixturesDir)) {
    mkdir($fixturesDir, 0755, true);
}

function writeJson(string $path, array $data): void
{
    $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    file_put_contents($path, $json . "\n");
}

function headerClassFromName(string $short): string
{
    return match ($short) {
        'AddressHeader' => AddressHeader::class,
        'DateHeader' => DateHeader::class,
        'GenericHeader' => GenericHeader::class,
        'IdHeader' => IdHeader::class,
        'ParameterHeader' => ParameterHeader::class,
        'ReceivedHeader' => ReceivedHeader::class,
        'SubjectHeader' => SubjectHeader::class,
        default => throw new RuntimeException("Unknown header class: $short"),
    };
}

function shortHeaderClass(IHeader $header): string
{
    $full = $header::class;
    $pos = strrpos($full, '\\');
    return $pos === false ? $full : substr($full, $pos + 1);
}

function serializeHeader(IHeader $header, array $case = []): array
{
    $out = [
        'class' => shortHeaderClass($header),
        'name' => $header->getName(),
        'raw_value' => $header->getRawValue(),
        'value' => $header->getValue(),
        'decoded_value' => $header->getDecodedValue(),
        'comments' => array_values($header->getComments()),
        'string' => (string) $header,
        'has_errors' => $header->hasErrors(),
    ];

    if ($header instanceof AddressHeader) {
        $out['email'] = $header->getEmail();
        $out['person_name'] = $header->getPersonName();
        $out['addresses'] = array_values(array_map(
            static fn ($a) => ['name' => $a->getName(), 'email' => $a->getEmail()],
            $header->getAddresses()
        ));
        $out['groups'] = array_values(array_map(
            static fn ($g) => [
                'name' => $g->getName(),
                'addresses' => array_values(array_map(
                    static fn ($a) => ['name' => $a->getName(), 'email' => $a->getEmail()],
                    $g->getAddresses()
                )),
            ],
            $header->getGroups()
        ));
        if (isset($case['check_emails'])) {
            $checks = [];
            foreach ($case['check_emails'] as $email) {
                $checks[$email] = $header->hasAddress($email);
            }
            $out['has_address'] = $checks;
        }
    } elseif ($header instanceof DateHeader) {
        $dt = $header->getDateTimeImmutable();
        $out['timestamp'] = $dt?->getTimestamp();
        $out['iso8601_utc'] = $dt?->setTimezone(new DateTimeZone('UTC'))->format(DateTimeInterface::ATOM);
        $out['offset_seconds'] = $dt?->getOffset();
    } elseif ($header instanceof IdHeader) {
        $out['id'] = $header->getId();
        $out['ids'] = array_values($header->getIds());
    } elseif ($header instanceof ReceivedHeader) {
        $dt = $header->getDateTime();
        $out['from_name'] = $header->getFromName();
        $out['from_hostname'] = $header->getFromHostname();
        $out['from_address'] = $header->getFromAddress();
        $out['by_name'] = $header->getByName();
        $out['by_hostname'] = $header->getByHostname();
        $out['by_address'] = $header->getByAddress();
        $out['via'] = $header->getValueFor('via');
        $out['with'] = $header->getValueFor('with');
        $out['id'] = $header->getValueFor('id');
        $out['for'] = $header->getValueFor('for');
        $out['timestamp'] = $dt?->getTimestamp();
        $out['iso8601_utc'] = $dt !== null
            ? DateTimeImmutable::createFromMutable($dt)->setTimezone(new DateTimeZone('UTC'))->format(DateTimeInterface::ATOM)
            : null;
    } elseif ($header instanceof ParameterHeader) {
        $params = [];
        foreach ($case['check_params'] ?? [] as $param) {
            $params[$param] = [
                'has' => $header->hasParameter($param),
                'value' => $header->getValueFor($param),
            ];
        }
        $out['params'] = $params;
    }

    return $out;
}

function rawBytesFromCase(array $case): string
{
    if (isset($case['raw_base64'])) {
        $decoded = base64_decode($case['raw_base64'], true);
        if ($decoded === false) {
            throw new RuntimeException('Invalid raw_base64 in case ' . $case['id']);
        }
        if (isset($case['append_raw_base64'])) {
            $extra = base64_decode($case['append_raw_base64'], true);
            if ($extra === false) {
                throw new RuntimeException('Invalid append_raw_base64 in case ' . $case['id']);
            }
            $decoded .= $extra;
        }
        return $decoded;
    }
    return (string) ($case['raw'] ?? '');
}

function serializePartSummary(IMessagePart $part): array
{
    $binaryStream = $part->getBinaryContentStream();
    $binary = $binaryStream !== null ? (string) $binaryStream : null;
    $summary = [
        'is_mime' => $part->isMime(),
        'is_multipart' => ($part instanceof IMimePart) ? $part->isMultiPart() : false,
        'is_text_part' => $part->isTextPart(),
        'is_signature_part' => ($part instanceof IMimePart) ? $part->isSignaturePart() : false,
        'has_content' => $part->hasContent(),
        'content_type' => $part->getContentType(),
        'charset' => $part->getCharset(),
        'content_disposition' => $part->getContentDisposition(),
        'content_transfer_encoding' => $part->getContentTransferEncoding(),
        'content_id' => $part->getContentId(),
        'filename' => $part->getFilename(),
        'content_utf8' => $part->isTextPart() ? $part->getContent() : null,
        'binary_base64' => $binary !== null ? base64_encode($binary) : null,
    ];
    if ($part instanceof IUUEncodedPart) {
        $summary['unix_file_mode'] = $part->getUnixFileMode();
    }
    if ($part instanceof IMimePart) {
        $summary['child_count'] = $part->getChildCount();
    }
    return $summary;
}

function serializeMessage(IMessage $msg, array $case = []): array
{
    $textParts = [];
    for ($i = 0; $i < $msg->getTextPartCount(); $i++) {
        $textParts[] = [
            'content' => $msg->getTextContent($i),
            'charset' => $msg->getTextPart($i)?->getCharset(),
            'content_type' => $msg->getTextPart($i)?->getContentType(),
        ];
    }

    $htmlParts = [];
    for ($i = 0; $i < $msg->getHtmlPartCount(); $i++) {
        $htmlParts[] = [
            'content' => $msg->getHtmlContent($i),
            'charset' => $msg->getHtmlPart($i)?->getCharset(),
            'content_type' => $msg->getHtmlPart($i)?->getContentType(),
        ];
    }

    $attachments = [];
    foreach ($msg->getAllAttachmentParts() as $att) {
        $attachments[] = serializePartSummary($att);
    }

    $allParts = [];
    foreach ($msg->getAllParts() as $p) {
        $allParts[] = serializePartSummary($p);
    }

    $rawHeaders = $msg->getRawHeaders();
    $sigPart = $msg->getSignaturePart();

    $out = [
        'is_mime' => $msg->isMime(),
        'is_multipart' => $msg->isMultiPart(),
        'content_type' => $msg->getContentType(),
        'charset' => $msg->getCharset(),
        'subject' => $msg->getSubject(),
        'message_id' => $msg->getMessageId(),
        'raw_headers' => $rawHeaders,
        'part_count' => $msg->getPartCount(),
        'child_count' => $msg->getChildCount(),
        'text_part_count' => $msg->getTextPartCount(),
        'text_parts' => $textParts,
        'html_part_count' => $msg->getHtmlPartCount(),
        'html_parts' => $htmlParts,
        'attachment_count' => $msg->getAttachmentCount(),
        'attachments' => $attachments,
        'all_parts' => $allParts,
        'has_signature_part' => $sigPart !== null,
        'signature_content' => $sigPart?->getContent(),
        'signed_message_string' => $sigPart !== null ? $msg->getSignedMessageAsString() : null,
        'has_errors' => $msg->hasErrors(),
        'has_any_errors' => $msg->hasAnyErrors(),
        'has_any_errors_validated' => $msg->hasAnyErrors(true),
        'has_any_notices_validated' => $msg->hasAnyErrors(true, LogLevel::NOTICE),
        'error_count_validated' => count($msg->getAllErrors(true)),
        'notice_count_validated' => count($msg->getAllErrors(true, LogLevel::NOTICE)),
    ];

    if (isset($case['lookup_cid'])) {
        $cidPart = $msg->getPartByContentId($case['lookup_cid']);
        $out['lookup_cid_result'] = $cidPart !== null ? serializePartSummary($cidPart) : null;
    }

    if (($case['id'] ?? '') === 'msg-part-filters-and-traversal') {
        $out['filter_counts'] = [
            'from_content_type_plain' => $msg->getPartCount(PartFilter::fromContentType('text/plain')),
            'from_inline_content_type_plain' => $msg->getPartCount(PartFilter::fromInlineContentType('text/plain')),
            'from_disposition_inline' => $msg->getPartCount(PartFilter::fromDisposition('inline')),
            'from_disposition_attachment' => $msg->getPartCount(PartFilter::fromDisposition('attachment')),
            'from_header_x_category_primary' => $msg->getPartCount(PartFilter::fromHeaderValue('X-Category', 'primary')),
            'from_attachment_filter' => $msg->getPartCount(PartFilter::fromAttachmentFilter()),
            'by_mime_type_plain' => $msg->getCountOfPartsByMimeType('text/plain'),
            'by_mime_type_html' => $msg->getCountOfPartsByMimeType('text/html'),
        ];
    }

    return $out;
}

// 1. Headers
$headerFactory = MailMimeParser::getGlobalContainer()->get(HeaderFactory::class);
$headerCasesData = json_decode(file_get_contents($casesDir . '/headers.json'), true, 512, JSON_THROW_ON_ERROR);
$headerFixtures = [];

foreach ($headerCasesData['cases'] as $case) {
    if (($case['op'] ?? null) === 'normalize_name') {
        $mapped = [];
        foreach ($case['inputs'] as $in) {
            $mapped[$in] = $headerFactory->getNormalizedHeaderName($in);
        }
        $headerFixtures[] = [
            'id' => $case['id'],
            'ability' => $case['ability'],
            'input' => $case,
            'expected' => ['normalized' => $mapped],
        ];
        continue;
    }

    if (isset($case['as_type'])) {
        $header = $headerFactory->newInstanceOf(
            $case['name'],
            $case['value'],
            headerClassFromName($case['as_type'])
        );
    } else {
        $header = $headerFactory->newInstance($case['name'], $case['value']);
    }

    $headerFixtures[] = [
        'id' => $case['id'],
        'ability' => $case['ability'],
        'input' => $case,
        'expected' => serializeHeader($header, $case),
    ];
}
writeJson($fixturesDir . '/headers.json', ['schema' => 1, 'cases' => $headerFixtures]);

// 2. Messages
$messageCasesData = json_decode(file_get_contents($casesDir . '/messages.json'), true, 512, JSON_THROW_ON_ERROR);
$messageFixtures = [];

foreach ($messageCasesData['cases'] as $case) {
    $diConfig = [];
    if (isset($case['fallback_charset'])) {
        $diConfig['defaultFallbackCharset'] = $case['fallback_charset'];
    }
    foreach ($case['limits'] ?? [] as $k => $v) {
        $diConfig[$k] = $v;
    }

    $parser = new MailMimeParser(null, $diConfig !== [] ? $diConfig : null, false);
    $raw = rawBytesFromCase($case);
    $msg = $parser->parse($raw, true);

    if (isset($case['charset_override'])) {
        $msg->setCharsetOverride($case['charset_override']);
    }

    $messageFixtures[] = [
        'id' => $case['id'],
        'ability' => $case['ability'],
        'input' => $case,
        'expected' => serializeMessage($msg, $case),
    ];
}
writeJson($fixturesDir . '/messages.json', ['schema' => 1, 'cases' => $messageFixtures]);

// 3. Editing & re-serialization
$editCasesData = json_decode(file_get_contents($casesDir . '/editing.json'), true, 512, JSON_THROW_ON_ERROR);
$editFixtures = [];

foreach ($editCasesData['cases'] as $case) {
    $parser = new MailMimeParser(null, null, false);
    $raw = rawBytesFromCase($case);
    $msg = $parser->parse($raw, true);

    foreach ($case['operations'] as $op) {
        match ($op['op']) {
            'set_raw_header' => $msg->setRawHeader($op['name'], $op['value'], $op['offset'] ?? 0),
            'add_raw_header' => $msg->addRawHeader($op['name'], $op['value']),
            'remove_header' => $msg->removeHeader($op['name']),
            'remove_single_header' => $msg->removeSingleHeader($op['name'], $op['offset'] ?? 0),
            'set_text_part' => $msg->setTextPart($op['content'], $op['charset'] ?? 'UTF-8'),
            'set_html_part' => $msg->setHtmlPart($op['content'], $op['charset'] ?? 'UTF-8'),
            'remove_text_part' => $msg->removeTextPart($op['index'] ?? 0),
            'remove_all_text_parts' => $msg->removeAllTextParts($op['move_related'] ?? true),
            'remove_html_part' => $msg->removeHtmlPart($op['index'] ?? 0),
            'remove_all_html_parts' => $msg->removeAllHtmlParts($op['move_related'] ?? true),
            'add_attachment' => $msg->addAttachmentPart(
                $op['content'],
                $op['mime_type'],
                $op['filename'] ?? null,
                $op['disposition'] ?? 'attachment',
                $op['encoding'] ?? 'base64'
            ),
            'remove_attachment' => $msg->removeAttachmentPart($op['index']),
            'set_content' => $msg->setContent($op['content'], $op['charset'] ?? 'UTF-8'),
            'detach_content' => $msg->detachContentStream(),
            'remove_child_at' => (static function (IMessage $m, int $idx): void {
                $child = $m->getChild($idx);
                if ($child !== null) {
                    $m->removePart($child);
                }
            })($msg, $op['index']),
            'add_child_text' => (static function (IMessage $m, string $content, ?int $pos): void {
                $factory = MailMimeParser::getGlobalContainer()->get(IMimePartFactory::class);
                $part = $factory->newInstance();
                $part->setRawHeader('Content-Type', 'text/plain; charset=UTF-8');
                $part->setContent($content);
                $m->addChild($part, $pos);
            })($msg, $op['content'], $op['position'] ?? null),
            'remove_all_parts_by_mime' => $msg->removeAllParts(PartFilter::fromContentType($op['mime_type'])),
            'set_as_multipart_signed' => $msg->setAsMultipartSigned($op['micalg'], $op['protocol']),
            'set_signature' => $msg->setSignature($op['body']),
            default => throw new RuntimeException('Unknown edit op: ' . $op['op']),
        };
    }

    $serialized = (string) $msg;
    $reparsed = $parser->parse($serialized, true);
    $reparsedSummary = serializeMessage($reparsed, $case);
    // Strip non-deterministic boundary values from Content-Type raw header when boundary was generated
    $reparsedSummary['raw_headers'] = array_map(
        static function (array $hdr): array {
            if (strcasecmp($hdr[0], 'Content-Type') === 0) {
                $hdr[1] = preg_replace('/boundary="----=[^"]+"/', 'boundary="<GENERATED>"', $hdr[1]) ?? $hdr[1];
            }
            return $hdr;
        },
        $reparsedSummary['raw_headers']
    );

    $expected = [
        'reparsed' => $reparsedSummary,
    ];
    if (!empty($case['assert_exact_roundtrip'])) {
        $expected['exact_serialized_base64'] = base64_encode($serialized);
    }

    $editFixtures[] = [
        'id' => $case['id'],
        'ability' => $case['ability'],
        'input' => $case,
        'expected' => $expected,
    ];
}
writeJson($fixturesDir . '/editing.json', ['schema' => 1, 'cases' => $editFixtures]);

// 4. Provenance manifest
$lock = json_decode(file_get_contents(__DIR__ . '/composer.lock'), true, 512, JSON_THROW_ON_ERROR);
$packages = [];
foreach ($lock['packages'] as $pkg) {
    $packages[$pkg['name']] = $pkg['version'];
}
ksort($packages);

$counts = [
    'headers' => count($headerFixtures),
    'messages' => count($messageFixtures),
    'editing' => count($editFixtures),
];

$manifest = [
    'format_version' => 1,
    'generator' => 'conformance/php/generate.php',
    'php' => PHP_VERSION,
    'extensions' => [
        'mbstring' => phpversion('mbstring') ?: 'polyfill',
        'iconv' => phpversion('iconv') ?: 'polyfill',
    ],
    'packages' => $packages,
    'case_counts' => $counts,
    'total_cases' => array_sum($counts),
    'files' => [
        'headers.json',
        'messages.json',
        'editing.json',
    ],
];
writeJson($fixturesDir . '/manifest.json', $manifest);

fwrite(STDOUT, "Generated {$manifest['total_cases']} conformance fixtures.\n");
