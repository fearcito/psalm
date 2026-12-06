<?php

declare(strict_types=1);

namespace Psalm\Internal\Online;

use RuntimeException;

/**
 * The repository's declared stack (Compose or Dockerfile) could not be built, e.g. because its base image no longer
 * resolves.
 *
 * @internal
 */
final class StackBuildFailed extends RuntimeException
{
}
