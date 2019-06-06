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
        # for example, the user might be obtained reading a local certificate, or a property of the context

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