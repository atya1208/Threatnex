from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.core.config import Settings, mask_database_url


def test_default_settings_bind_loopback_and_db_unconfigured() -> None:
    settings = Settings(_env_file=None)
    assert settings.app_name == "THREATNEX"
    assert settings.app_version == "0.2.2"
    assert settings.host == "127.0.0.1"
    assert settings.port == 8000
    assert settings.env == "dev"
    assert settings.database_configured is False
    assert settings.database_url is None
    assert settings.database_pool_size == 5
    assert "http://127.0.0.1:5173" in settings.cors_origin_list


def test_rejects_wildcard_cors_origin() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, cors_origins="*")


def test_rejects_invalid_port() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, port=80)


def test_rejects_invalid_env() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, env="invalid")  # type: ignore[arg-type]


def test_accepts_valid_psycopg3_database_url_and_masks_credentials() -> None:
    url = "postgresql+psycopg://threatnex_app:TopSecretPass99!@127.0.0.1:5432/threatnex_dev"
    settings = Settings(_env_file=None, database_url=url)

    assert settings.database_configured is True
    assert "TopSecretPass99!" not in repr(settings)
    assert "threatnex_app" not in repr(settings)
    assert settings.masked_database_url == (
        "postgresql+psycopg://***:***@127.0.0.1:5432/threatnex_dev"
    )
    assert mask_database_url(url) == settings.masked_database_url


def test_accepts_ipv6_and_query_params_and_masks_safely() -> None:
    url = "postgresql+psycopg://dbuser:MyV6Pass@[::1]:5432/threatnex_dev?sslmode=require"
    settings = Settings(_env_file=None, database_url=url)

    assert settings.database_configured is True
    assert settings.masked_database_url == (
        "postgresql+psycopg://***:***@[::1]:5432/threatnex_dev?sslmode=require"
    )


def test_blank_database_url_treated_as_unconfigured() -> None:
    settings = Settings(_env_file=None, database_url="   ")
    assert settings.database_configured is False
    assert settings.database_url is None


@pytest.mark.parametrize(
    ("bad_url", "expected_fragment"),
    [
        # Missing host (the exact failing defect input and port-only variant)
        ("postgresql+psycopg://leakuser:secretpass@/threatnex", "hostname"),
        ("postgresql+psycopg://leakuser:secretpass@:5432/threatnex", "hostname"),
        # Invalid port (non-numeric, out-of-range, zero, negative)
        ("postgresql+psycopg://leakuser:secretpass@127.0.0.1:notaport/threatnex", "port"),
        ("postgresql+psycopg://leakuser:secretpass@127.0.0.1:70000/threatnex", "port"),
        ("postgresql+psycopg://leakuser:secretpass@127.0.0.1:0/threatnex", "port"),
        ("postgresql+psycopg://leakuser:secretpass@127.0.0.1:-5/threatnex", "port"),
        # Missing or malformed database name
        ("postgresql+psycopg://leakuser:secretpass@127.0.0.1:5432/", "database name"),
        ("postgresql+psycopg://leakuser:secretpass@127.0.0.1:5432", "database name"),
        ("postgresql+psycopg://leakuser:secretpass@127.0.0.1:5432/db/extra", "database name"),
        # Wrong scheme / malformed URLs / unencoded '@' / whitespace / fragment / empty username
        ("postgresql://leakuser:secretpass@127.0.0.1:5432/threatnex", "postgresql+psycopg://"),
        ("sqlite:///local.db", "postgresql+psycopg://"),
        ("not-a-url-leakuser-secretpass", "postgresql+psycopg://"),
        ("postgresql+psycopg://leakuser:secretpass@[::1:5432/threatnex", "invalid uri"),
        ("postgresql+psycopg://leakuser:sec@retpass@127.0.0.1:5432/threatnex", "unencoded '@'"),
        ("postgresql+psycopg://leakuser:secretpass@127.0.0.1:5432/my db", "whitespace"),
        ("postgresql+psycopg://leakuser:secretpass@127.0.0.1:5432/threatnex#frag", "fragment"),
        ("postgresql+psycopg://:secretpass@127.0.0.1:5432/threatnex", "username"),
    ],
)
def test_rejects_invalid_database_urls_without_leaking_credentials(
    bad_url: str, expected_fragment: str
) -> None:
    with pytest.raises(ValidationError) as exc_info:
        Settings(_env_file=None, database_url=bad_url)

    exc = exc_info.value
    rendered_outputs = [
        str(exc),
        repr(exc),
        str(exc.errors()),
        str(exc.errors(include_input=True)),
        exc.json(),
    ]

    assert expected_fragment.lower() in str(exc).lower()
    for rendered in rendered_outputs:
        assert "secretpass" not in rendered
        assert "sec@retpass" not in rendered
        assert "leakuser" not in rendered
        assert bad_url not in rendered


def test_model_validate_also_hides_invalid_database_credentials() -> None:
    bad_url = "postgresql+psycopg://mvuser:mvsecret@/threatnex"
    with pytest.raises(ValidationError) as exc_info:
        Settings.model_validate({"database_url": bad_url})

    exc = exc_info.value
    for rendered in (str(exc), repr(exc), str(exc.errors()), exc.json()):
        assert "mvuser" not in rendered
        assert "mvsecret" not in rendered
        assert bad_url not in rendered


def test_rejects_invalid_pool_bounds() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, database_pool_size=0)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, database_pool_recycle=10)
