"""WebSocket API for the Ctrlable Store panel."""
from __future__ import annotations

import logging

import voluptuous as vol
from homeassistant.components import websocket_api
from homeassistant.core import HomeAssistant, callback

from .const import DOMAIN
from .deps import dependents, install_plan
from .installer import install_zip, installed_version, uninstall
from .store_client import async_build_client
from .versions import ahead, update_available

_LOGGER = logging.getLogger(__name__)


@callback
def async_register(hass: HomeAssistant) -> None:
    websocket_api.async_register_command(hass, ws_catalog)
    websocket_api.async_register_command(hass, ws_install)
    websocket_api.async_register_command(hass, ws_uninstall)
    websocket_api.async_register_command(hass, ws_restart)


async def _client(hass: HomeAssistant):
    """Fresh client from the CURRENT agent creds (never a stale token)."""
    return await async_build_client(hass, hass.data[DOMAIN]["instance_id"])


@websocket_api.websocket_command({vol.Required("type"): "ctrlable_store/catalog"})
@websocket_api.async_response
async def ws_catalog(hass, connection, msg):
    cc = hass.data[DOMAIN]["cc_dir"]
    client = await _client(hass)
    if not client.configured:
        connection.send_result(msg["id"], {"configured": False, "provisioned": False, "products": []})
        return
    try:
        res = await client.get_catalog()
    except Exception as err:  # noqa: BLE001
        connection.send_error(msg["id"], "catalog_failed", str(err))
        return
    products = res.get("products", [])
    for p in products:
        inst = installed_version(cc, p["product"])
        p["installed_version"] = inst
        p["installed"] = bool(inst)
        p["update_available"] = update_available(inst, p["version"])
        p["installed_ahead"] = ahead(inst, p["version"])
    connection.send_result(msg["id"], {
        "configured": True, "provisioned": bool(res.get("provisioned")), "products": products,
    })


@websocket_api.websocket_command(
    {vol.Required("type"): "ctrlable_store/install", vol.Required("product"): str}
)
@websocket_api.async_response
async def ws_install(hass, connection, msg):
    cc = hass.data[DOMAIN]["cc_dir"]
    product = msg["product"]
    try:
        client = await _client(hass)
        catalog = await client.get_catalog()
        products = catalog.get("products", [])
        installed = {p["product"] for p in products if installed_version(cc, p["product"])}
        # Whatever it requires goes in first (e.g. Ctrlable Zigbee before its add-on).
        plan = install_plan(product, products, installed)
        by_name = {p["product"]: p for p in products}
        done = []
        for name in plan:
            entry = by_name[name]
            blob = await client.download(name, entry["version"], entry.get("sha256"))
            done.append({"product": name, "version": await hass.async_add_executor_job(install_zip, cc, name, blob)})
    except Exception as err:  # noqa: BLE001
        _LOGGER.exception("Ctrlable Store install failed")
        connection.send_error(msg["id"], "install_failed", str(err))
        return
    connection.send_result(msg["id"], {
        "product": product, "version": done[-1]["version"], "installed": done, "restart_required": True,
    })


@websocket_api.websocket_command(
    {vol.Required("type"): "ctrlable_store/uninstall", vol.Required("product"): str}
)
@websocket_api.async_response
async def ws_uninstall(hass, connection, msg):
    cc = hass.data[DOMAIN]["cc_dir"]
    needed_by = await hass.async_add_executor_job(dependents, cc, msg["product"])
    if needed_by:
        connection.send_error(msg["id"], "required", f"{msg['product']} is needed by {', '.join(needed_by)}: remove that first")
        return
    try:
        await hass.async_add_executor_job(uninstall, cc, msg["product"])
    except Exception as err:  # noqa: BLE001
        connection.send_error(msg["id"], "uninstall_failed", str(err))
        return
    connection.send_result(msg["id"], {"product": msg["product"], "restart_required": True})


@websocket_api.websocket_command({vol.Required("type"): "ctrlable_store/restart"})
@websocket_api.async_response
async def ws_restart(hass, connection, msg):
    connection.send_result(msg["id"], {"restarting": True})
    await hass.services.async_call("homeassistant", "restart", blocking=False)
