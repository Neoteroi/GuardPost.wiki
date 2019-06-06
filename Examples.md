* [Synchronous authentication](https://github.com/RobertoPrevato/GuardPost/wiki/Examples#synchronous-authentication)
* [Synchronous authorization](https://github.com/RobertoPrevato/GuardPost/wiki/Examples#synchronous-authorization)
* [Asynchronous authentication](https://github.com/RobertoPrevato/GuardPost/wiki/Examples#asynchronous-authentication)
* [Asynchronous authorization](https://github.com/RobertoPrevato/GuardPost/wiki/Examples#asynchronous-authorization)

# Synchronous authentication

```python
from typing import Dict, Optional
from guardpost.authentication import User, Identity
from guardpost.synchronous.authentication import AuthenticationStrategy, AuthenticationHandler


class HttpRequest:

    def __init__(self, headers: Dict[str, str], cookies: Dict[str, str]):
        self.headers = headers
        self.cookies = cookies
        self.user = None  # type: User


class CookieAuthenticationHandler(AuthenticationHandler):
    """Tries to identify a user from a cookie containing an access token."""

    def __init__(self, cookie_name: str):
        self.cookie_name = cookie_name

    def authenticate(self, context: HttpRequest) -> Optional[Identity]:
        cookie_value = context.cookies.get(self.cookie_name)

        if not cookie_value:
            return

        # ... do something to obtain a user from the value of the cookie
        user = User({
            'id': '1',
            'name': 'John Doe'
        })
        # if you obtain an user with this handler, attach it to your context
        context.user = user
        return user


# NB: a strategy can use many authentication handlers, according to use cases
strategy = AuthenticationStrategy(CookieAuthenticationHandler('access_cookie'))


if __name__ == '__main__':
    context = HttpRequest({}, {'access_code': 'This is just an example'})

    strategy.authenticate(context)

    assert context.user.id == '1'
    assert context.user.name == 'John Doe'
```

# Synchronous authorization

```python
from guardpost.authentication import Identity
from guardpost.synchronous.authorization import (Requirement,
                                                 AuthorizationContext,
                                                 AuthorizationStrategy,
                                                 Policy)

# CommandContext is implemented according to your notion of method context and identity that executes an action
# Policies and requirements are configured as needed


class CommandContext:

    def __init__(self, identity: Identity):
        self.identity = identity


class GroupRequirement(Requirement):

    def __init__(self, expected_group: str):
        self.expected_group = expected_group

    def handle(self, context: AuthorizationContext):
        identity = context.identity

        if not identity:
            return

        if identity.has_claim_value('group', self.expected_group):
            context.succeed(self)

    def __str__(self):
        return f'{self.expected_group} Group'


def request_identity_getter(arguments):
    return arguments.get('context').identity


auth = AuthorizationStrategy(request_identity_getter,
                             Policy('admin', GroupRequirement('admins')),
                             Policy('superuser', GroupRequirement('superusers')))


@auth(policy='admin')
def some_method(context: CommandContext):
    # example...
    return context


# NB: in this example, the method is executed only if the identity associated with the context argument
# is populated and satisfies the configured requirement, by policy.
# Otherwise, an UnauthorizedError is thrown
# NB:
# 1. every strategy can have many policies configured
# 2. every policy can have many requirements configured: all of which must be satisfied to execute decorated methods
# 3. authorization strategy is not concerned with authentication part, but it needs a way to obtain a user (or service)
#    identity. This is determined by the first argument of the authorization strategy: a method that returns an identity
# 4. override __str__ method of your requirements, to produce better error messages

# This works fine, because the context is populated with an identity with `admin` group:
value = some_method(CommandContext(Identity({
    'group': 'admins'
})))


# This throws UnauthorizedError:
value = some_method(CommandContext(Identity({
    'group': 'users'
})))
```

# Asynchronous authentication

```python
"""
This example illustrate the use of classes for asynchronous authentication.
"""
from typing import Dict, Optional, Sequence
from guardpost.authentication import User, Identity
from guardpost.asynchronous.authentication import AuthenticationStrategy, AuthenticationHandler


class HttpRequest:

    def __init__(self, headers: Dict[str, str], cookies: Dict[str, str]):
        self.headers = headers
        self.cookies = cookies
        self.user = None  # type: User


class JWTBearerAuthenticationHandler(AuthenticationHandler):
    """Tries to identify a user from a JWT Bearer access token."""

    def __init__(self,
                 valid_issuers: Sequence[str],
                 valid_audiences: Sequence[str],
                 header_name: str = 'Authorization'):
        self.header_name = header_name
        self.valid_issuers = valid_issuers
        self.valid_audiences = valid_audiences

    async def authenticate(self, context: HttpRequest) -> Optional[Identity]:
        authorization_value = context.headers.get(self.header_name)

        if not authorization_value:
            return

        if not authorization_value.startswith('Bearer '):
            return

        token = authorization_value[7:]
        # TODO: parse JWT token using a library such as PyJWT (https://pyjwt.readthedocs.io/en/latest/)
        # NOTA BENE: this might involve a web request (not every time, but at least once in a while)
        # to fetch a public RSA from the `kid` value of the JWT head part (see JWKS)
        # Unless this is done somewhere else!

        # For this example,
        # imagine that public RSA keys are fetched once in a while,
        # since the keys used by the issuer might change during the lifetime of the
        # web application running this code
        # In such context, it makes sense to use asynchronous code here.
        pass


# NB: a strategy can use many authentication handlers, according to use cases
strategy = AuthenticationStrategy(JWTBearerAuthenticationHandler(['my-issuer'],
                                                                 ['my-audience']))
```

# Asynchronous authorization

```python
from guardpost.authentication import Identity
from guardpost.asynchronous.authorization import (AsyncRequirement as Requirement,
                                                  AuthorizationContext,
                                                  AuthorizationStrategy,
                                                  Policy)

# CommandContext is implemented according to your notion of method context and identity that executes an action
# Policies and requirements are configured as needed


class CommandContext:

    def __init__(self, identity: Identity):
        self.identity = identity


class GroupRequirement(Requirement):

    def __init__(self, expected_group: str):
        self.expected_group = expected_group

    async def handle(self, context: AuthorizationContext):
        identity = context.identity

        if not identity:
            return

        if identity.has_claim_value('group', self.expected_group):
            context.succeed(self)


def request_identity_getter(arguments):
    return arguments.get('context').identity


auth = AuthorizationStrategy(request_identity_getter,
                             Policy('admin', GroupRequirement('admins')),
                             Policy('superuser', GroupRequirement('superusers')))


@auth(policy='admin')
async def some_method(context: CommandContext):
    # example...
    return context


# NB: in this example, the method is executed only if the identity associated with the context argument
# is populated and satisfies the configured requirement, by policy.
# Otherwise, an UnauthorizedError is thrown
# NB:
# 1. every strategy can have many policies configured
# 2. every policy can have many requirements configured: all of which must be satisfied to execute decorated methods
# 3. authorization strategy is not concerned with authentication part, but it needs a way to obtain a user (or service)
#    identity. This is determined by the first argument of the authorization strategy: a method that returns an identity
# 4. override __str__ method of your requirements, to produce better error messages

async def example():
    # This works fine, because the context is populated with an identity with `admin` group:
    value = await some_method(CommandContext(Identity({
        'group': 'admins'
    })))


    # This throws UnauthorizedError:
    value = await some_method(CommandContext(Identity({
        'group': 'users'
    })))
```