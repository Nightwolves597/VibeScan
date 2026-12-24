"""Serialisation helpers. Intentionally insecure fixture: do not run."""

import pickle

import yaml


def load_cart(blob):
    return pickle.loads(blob)


def load_settings(text):
    return yaml.load(text)
