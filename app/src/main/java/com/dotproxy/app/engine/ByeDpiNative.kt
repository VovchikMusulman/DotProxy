package com.dotproxy.app.engine

object ByeDpiNative {
    init {
        System.loadLibrary("byedpi")
    }

    external fun jniStartProxy(args: Array<String>): Int
    external fun jniStopProxy(): Int
}
