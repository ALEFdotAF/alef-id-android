package com.alef.id.android

import org.json.JSONArray
import org.json.JSONObject

internal fun JSONObject.toStringAnyMap(): Map<String, Any?> {
    val result = linkedMapOf<String, Any?>()
    for (key in keys()) result[key] = jsonValue(get(key))
    return result
}

private fun jsonValue(value: Any?): Any? = when (value) {
    JSONObject.NULL, null -> null
    is JSONObject -> value.toStringAnyMap()
    is JSONArray -> List(value.length()) { index -> jsonValue(value.get(index)) }
    else -> value
}
