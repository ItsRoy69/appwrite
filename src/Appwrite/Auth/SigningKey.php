<?php

namespace Appwrite\Auth;

use Utopia\System\System;

class SigningKey
{
    public const MIN_LENGTH = 32;

    public const PLACEHOLDERS = [
        'your-secret-key',
    ];

    public static function get(?string $key = null): string
    {
        $key = trim((string) ($key ?? System::getEnv('_APP_OPENSSL_KEY_V1', '')));

        foreach (self::PLACEHOLDERS as $placeholder) {
            if (strtolower($key) === strtolower($placeholder)) {
                throw new SigningKeyException(
                    '_APP_OPENSSL_KEY_V1 is still set to the insecure default placeholder "'.$placeholder.
                    '". Generate a unique key and set it before starting the server.'
                );
            }
        }

        if (strlen($key) < self::MIN_LENGTH) {
            throw new SigningKeyException(
                '_APP_OPENSSL_KEY_V1 must be at least '.self::MIN_LENGTH.
                ' characters long. Generate one with `openssl rand -hex 64`.'
            );
        }

        return $key;
    }

    public static function isValid(?string $key = null): bool
    {
        try {
            self::get($key);

            return true;
        } catch (SigningKeyException) {
            return false;
        }
    }
}
