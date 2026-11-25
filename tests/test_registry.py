import pytest

from secjudge.registry import Registry


class Base:
    pass


def test_register_and_get() -> None:
    reg: Registry[Base] = Registry("thing")

    @reg.register("a")
    class A(Base):
        pass

    assert reg.get("a") is A
    assert "a" in reg
    assert reg.names() == ["a"]


def test_duplicate_name_rejected() -> None:
    reg: Registry[Base] = Registry("thing")
    reg.register("a")(Base)
    with pytest.raises(ValueError, match="already registered"):
        reg.register("a")(Base)


def test_unknown_name_lists_known() -> None:
    reg: Registry[Base] = Registry("thing")
    reg.register("a")(Base)
    with pytest.raises(KeyError, match="known: a"):
        reg.get("b")
