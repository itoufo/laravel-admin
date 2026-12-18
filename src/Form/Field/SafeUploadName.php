<?php

namespace Encore\Admin\Form\Field;

use Illuminate\Contracts\Validation\Rule;
use Symfony\Component\HttpFoundation\File\UploadedFile;

/**
 * Reject upload file names that a web server could execute or read as its own config (CVE-2023-24249).
 */
class SafeUploadName implements Rule
{
    /**
     * Extensions that are never stored. `config('admin.upload.forbidden_extensions')` adds more.
     *
     * @var array
     */
    public static $forbiddenExtensions = [
        // PHP
        'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'pht', 'phtml', 'phar', 'phps', 'pgif',
        // Server side includes and CGI
        'shtml', 'shtm', 'stm', 'cgi', 'pl', 'py', 'sh',
        // Other server side scripts
        'asp', 'aspx', 'jsp', 'jspx', 'cfm',
        // Apache config
        'htaccess', 'htpasswd',
    ];

    /**
     * @return array
     */
    public static function forbiddenExtensions()
    {
        $extra = array_map('strtolower', (array) config('admin.upload.forbidden_extensions', []));

        return array_unique(array_merge(static::$forbiddenExtensions, $extra));
    }

    /**
     * Whether the name is safe to store. The name may contain sub directories, but not `..`.
     *
     * @param string|null $name
     *
     * @return bool
     */
    public static function isSafe($name)
    {
        $name = str_replace('\\', '/', (string) $name);

        if ($name === '' || strpos($name, "\0") !== false) {
            return false;
        }

        foreach (explode('/', $name) as $segment) {
            if (trim($segment) === '..') {
                return false;
            }
        }

        $basename = basename($name);

        // Dot files such as .htaccess and .user.ini.
        if ($basename === '' || $basename[0] === '.') {
            return false;
        }

        // Check every extension, because Apache may run `shell.php.jpg` as PHP.
        $extensions = array_slice(explode('.', $basename), 1);
        $forbidden = static::forbiddenExtensions();

        foreach ($extensions as $extension) {
            if (in_array(strtolower(rtrim($extension, " .\t")), $forbidden, true)) {
                return false;
            }
        }

        return true;
    }

    /**
     * {@inheritdoc}
     */
    public function passes($attribute, $value)
    {
        if (!$value instanceof UploadedFile) {
            return true;
        }

        return static::isSafe($value->getClientOriginalName());
    }

    /**
     * {@inheritdoc}
     */
    public function message()
    {
        $key = 'admin.upload_forbidden';

        return trans()->has($key) ? trans($key) : 'The :attribute is not an allowed file type.';
    }
}
