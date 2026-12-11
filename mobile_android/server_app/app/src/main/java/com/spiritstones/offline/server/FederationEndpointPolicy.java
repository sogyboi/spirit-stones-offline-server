package com.spiritstones.offline.server;

import android.content.Context;

/** Explicit persisted opt-in for approved public federation endpoints. */
public final class FederationEndpointPolicy {
    private static final String PREFS="server_settings",ALLOW_PUBLIC="allow_approved_public_peers";
    private FederationEndpointPolicy(){}
    public static boolean allowed(Context context){return context.getSharedPreferences(PREFS,Context.MODE_PRIVATE).getBoolean(ALLOW_PUBLIC,false);}
    public static void set(Context context,boolean allowed){if(!context.getSharedPreferences(PREFS,Context.MODE_PRIVATE).edit().putBoolean(ALLOW_PUBLIC,allowed).commit())throw new IllegalStateException("Cannot persist Internet endpoint policy");}
}
