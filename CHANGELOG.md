# Version 2.0.0

## Bugfixes

* None

## Features

* Compatibility with PHP 8 (requires at least 8.2)
* Update to lcobucci/jwt 5, that has another API than version 3.4, needs the extension sodium and refuses keys that are too short (HS256 needs at least 256 bits)
* JwtPrincipalDecorator::fromClaim() also accepts an array, because lcobucci/jwt returns claims as array since version 4
* Use Strng instead of String of appserver-io/lang, the name is reserved

# Version 1.0.0

## Bugfixes

* None

## Features

* Initial Release
