import io
import json
import logging
import os
import time

import oci


# -----------------------------
# Logging
# -----------------------------
logger = logging.getLogger()
logger.setLevel(logging.INFO)

if not logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    )
    logger.addHandler(handler)


# -----------------------------
# Configuration
# -----------------------------

## COMPARTMENT
ALLOWED_COMPARTMENT_OCID = os.getenv(
    "ALLOWED_COMPARTMENT_OCID",
    "<COMPARTMENT OCID>",
)

## TARGET
TARGET_NLB_ID = os.getenv(
    "TARGET_NLB_OCID",
    "<NLB OCI>",
)

## Capture Filter
CAPTURE_FILTER_ID = os.getenv(
    "CAPTURE_FILTER_OCID",
    "<CF OCID>",
)
## TAGS EDITOR
TAG_NAMESPACE = os.getenv("TAG_NAMESPACE", "<INSERT TAG>")
TAG_KEY = os.getenv("TAG_KEY", "<INSERT TAG KEY>")
TAG_VALUE = os.getenv("TAG_VALUE", "<INSERT TAG VALUE>")


## VTAP information
VXLAN_ID = int(os.getenv("VTAP_VXLAN_ID", "6307867"))
MAX_PACKET_SIZE = int(os.getenv("VTAP_MAX_PACKET_SIZE", "9000"))
VTAP_NAME_PREFIX = os.getenv("VTAP_NAME_PREFIX", "auto-vtap")

VNIC_RETRY_COUNT = int(os.getenv("VNIC_RETRY_COUNT", "15"))
VNIC_RETRY_SLEEP_SECONDS = int(os.getenv("VNIC_RETRY_SLEEP_SECONDS", "5"))


def _load_json_body(data: io.BytesIO | None) -> dict:
    if not data:
        return {}

    raw = data.getvalue()
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace").strip()
    else:
        raw = str(raw).strip()

    if not raw:
        return {}

    return json.loads(raw)


def _get_event_fields(payload: dict) -> tuple[str, str, dict]:
    """
    Expected OCI Events payload shape:
    {
      "data": {
        "resourceId": "...",
        "compartmentId": "...",
        "definedTags": { ... }
      }
    }
    """
    event_data = payload.get("data", {}) if isinstance(payload, dict) else {}

    instance_id = event_data.get("resourceId") or payload.get("resourceId")
    compartment_id = event_data.get("compartmentId") or payload.get("compartmentId")
    defined_tags = event_data.get("definedTags") or payload.get("definedTags") or {}

    if not instance_id:
        raise ValueError("Missing instance resourceId in event payload")
    if not compartment_id:
        raise ValueError("Missing compartmentId in event payload")

    return instance_id, compartment_id, defined_tags


def _instance_has_vtap_tag(defined_tags: dict) -> bool:
    try:
        value = defined_tags[TAG_NAMESPACE][TAG_KEY]
        return str(value).lower() == TAG_VALUE.lower()
    except Exception:
        return False


def _get_primary_vnic_id(compute_client, compartment_id: str, instance_id: str) -> str:
    last_error = None

    for attempt in range(1, VNIC_RETRY_COUNT + 1):
        try:
            attachments = compute_client.list_vnic_attachments(
                compartment_id=compartment_id,
                instance_id=instance_id,
            ).data

            if attachments:
                primary = next(
                    (a for a in attachments if getattr(a, "is_primary", False)),
                    attachments[0],
                )
                vnic_id = getattr(primary, "vnic_id", None)
                if vnic_id:
                    logger.info("Primary VNIC found: %s", vnic_id)
                    return vnic_id

            logger.info(
                "Primary VNIC not ready yet (attempt %s/%s). Retrying in %ss...",
                attempt,
                VNIC_RETRY_COUNT,
                VNIC_RETRY_SLEEP_SECONDS,
            )
            time.sleep(VNIC_RETRY_SLEEP_SECONDS)

        except Exception as e:
            last_error = e
            logger.exception("Error while looking up VNIC attachments")
            time.sleep(VNIC_RETRY_SLEEP_SECONDS)

    raise RuntimeError(
        f"Primary VNIC not found after {VNIC_RETRY_COUNT} retries"
    ) from last_error


def _get_vcn_id_from_vnic(vcn_client, vnic_id: str) -> str:
    vnic = vcn_client.get_vnic(vnic_id).data
    subnet = vcn_client.get_subnet(vnic.subnet_id).data
    vcn_id = subnet.vcn_id

    if not vcn_id:
        raise RuntimeError(f"Could not resolve VCN ID from subnet {vnic.subnet_id}")

    logger.info("Resolved VCN ID: %s", vcn_id)
    return vcn_id


def _vtap_already_exists(vcn_client, compartment_id: str, vnic_id: str, vcn_id: str) -> bool:
    vtaps = vcn_client.list_vtaps(compartment_id=compartment_id).data

    for vtap in vtaps:
        if (
            getattr(vtap, "source_id", None) == vnic_id
            and getattr(vtap, "vcn_id", None) == vcn_id
            and getattr(vtap, "target_id", None) == TARGET_NLB_ID
            and getattr(vtap, "vtap_capture_filter_id", None) == CAPTURE_FILTER_ID
        ):
            logger.info("Matching VTAP already exists: %s", getattr(vtap, "id", "unknown"))
            return True

    return False


def handler(ctx, data: io.BytesIO = None):
    try:
        payload = _load_json_body(data)
        logger.info("Received event payload")

        instance_id, compartment_id, defined_tags = _get_event_fields(payload)

        logger.info("Instance: %s", instance_id)
        logger.info("Compartment: %s", compartment_id)

        if compartment_id != ALLOWED_COMPARTMENT_OCID:
            logger.info(
                "Skipping instance %s because compartment %s is not allowed",
                instance_id,
                compartment_id,
            )
            return {
                "status": "skipped",
                "reason": "wrong compartment",
                "instance_id": instance_id,
            }

        if not _instance_has_vtap_tag(defined_tags):
            logger.info(
                "Skipping instance %s because required tag %s.%s=%s was not found",
                instance_id,
                TAG_NAMESPACE,
                TAG_KEY,
                TAG_VALUE,
            )
            return {
                "status": "skipped",
                "reason": "tag mismatch",
                "instance_id": instance_id,
            }

        signer = oci.auth.signers.get_resource_principals_signer()
        compute_client = oci.core.ComputeClient({}, signer=signer)
        vcn_client = oci.core.VirtualNetworkClient({}, signer=signer)

        vnic_id = _get_primary_vnic_id(compute_client, compartment_id, instance_id)
        vcn_id = _get_vcn_id_from_vnic(vcn_client, vnic_id)

        if _vtap_already_exists(vcn_client, compartment_id, vnic_id, vcn_id):
            return {
                "status": "skipped",
                "reason": "vtap already exists",
                "instance_id": instance_id,
                "vnic_id": vnic_id,
                "vcn_id": vcn_id,
            }

        vtap_name = f"{VTAP_NAME_PREFIX}-{instance_id[-6:]}"

        logger.info(
            "Creating VTAP %s for VNIC %s with target NLB %s",
            vtap_name,
            vnic_id,
            TARGET_NLB_ID,
        )

        create_vtap_details = oci.core.models.CreateVtapDetails(
            compartment_id=compartment_id,
            vcn_id=vcn_id,
            display_name=vtap_name,
            source_id=vnic_id,
            source_type="VNIC",
            target_id=TARGET_NLB_ID,
            target_type="NETWORK_LOAD_BALANCER",
            capture_filter_id=CAPTURE_FILTER_ID,
            encapsulation_protocol="VXLAN",
            vxlan_network_identifier=VXLAN_ID,
            max_packet_size=MAX_PACKET_SIZE,
        )

        vtap = vcn_client.create_vtap(create_vtap_details).data
        logger.info("VTAP created: %s", vtap.id)

        time.sleep(2)

        update_vtap_details = oci.core.models.UpdateVtapDetails(
            is_vtap_enabled=True
        )

        vcn_client.update_vtap(
            vtap_id=vtap.id,
            update_vtap_details=update_vtap_details,
        )

        logger.info("VTAP enabled: %s", vtap.id)

        return {
            "status": "success",
            "instance_id": instance_id,
            "vnic_id": vnic_id,
            "vcn_id": vcn_id,
            "vtap_id": vtap.id,
        }

    except Exception as e:
        logger.exception("VTAP function failed")
        return {
            "status": "error",
            "message": str(e),
        }
