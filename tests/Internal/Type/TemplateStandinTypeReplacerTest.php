<?php

declare(strict_types=1);

namespace Psalm\Tests\Internal\Type;

use ErrorException;
use Psalm\Internal\Type\TemplateBound;
use Psalm\Internal\Type\TemplateStandinTypeReplacer;
use Psalm\Tests\TestCase;
use Psalm\Type;

use function restore_error_handler;
use function set_error_handler;

final class TemplateStandinTypeReplacerTest extends TestCase
{
    public function testAnEmptyMappedTypeIsAlreadyItsOwnRoot(): void
    {
        $empty = Type::getInt()->getBuilder();
        $empty->removeType('int');
        $empty = $empty->freeze();

        set_error_handler(
            static function (int $severity, string $message, string $file, int $line): never {
                throw new ErrorException($message, 0, $severity, $file, $line);
            },
        );
        try {
            self::assertSame(
                $empty,
                TemplateStandinTypeReplacer::getRootTemplateType(
                    ['T' => ['C' => [new TemplateBound($empty)]]],
                    'T',
                    'C',
                    [],
                    $this->project_analyzer->getCodebase(),
                ),
            );
        } finally {
            restore_error_handler();
        }
    }
}
