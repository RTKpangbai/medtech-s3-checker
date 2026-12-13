"""SIMULATED S3 client for the local demo and tests.

Returns the response shapes boto3 returns for the three Get* calls, read from
a JSON fixture. No AWS credentials, network, or boto3 install is needed.
An entry of {"__error__": {"Code": ..., "Message": ...}} raises an error
shaped like botocore's ClientError (same .response["Error"]["Code"]).
"""
from __future__ import annotations

import json
from pathlib import Path


class SimulatedClientError(Exception):
    def __init__(self, code: str, message: str, operation_name: str):
        super().__init__(f"An error occurred ({code}) when calling the {operation_name} operation: {message}")
        self.response = {"Error": {"Code": code, "Message": message}}
        self.operation_name = operation_name


class FixtureS3Client:
    def __init__(self, fixture: dict):
        self._responses = fixture["responses"]
        self.calls: list[tuple[str, dict]] = []

    @classmethod
    def from_file(cls, path: str | Path) -> "FixtureS3Client":
        return cls(json.loads(Path(path).read_text()))

    def _answer(self, operation: str, kwargs: dict) -> dict:
        self.calls.append((operation, kwargs))
        bucket = kwargs["Bucket"]
        if bucket not in self._responses:
            raise SimulatedClientError("NoSuchBucket", "The specified bucket does not exist", operation)
        entry = self._responses[bucket].get(operation)
        if entry is None:
            raise SimulatedClientError("InternalError", f"fixture has no {operation} entry", operation)
        if "__error__" in entry:
            err = entry["__error__"]
            raise SimulatedClientError(err["Code"], err.get("Message", ""), operation)
        return json.loads(json.dumps(entry))  # copy, so checks cannot mutate the fixture

    def get_public_access_block(self, **kwargs):
        return self._answer("GetPublicAccessBlock", kwargs)

    def get_bucket_encryption(self, **kwargs):
        return self._answer("GetBucketEncryption", kwargs)

    def get_bucket_versioning(self, **kwargs):
        return self._answer("GetBucketVersioning", kwargs)
