package com.spiritstones.offline.server;

import android.content.Context;
import android.content.SharedPreferences;

/** Compatibility facade for the local game-server lifecycle. */
public final class ModePolicy {
    private ModePolicy() {}
    public static ModeController.Mode requireSupported(Context context){return ModeController.active();}
    public static String label(Context context){return ModeController.label(context);}
}
