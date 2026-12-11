package com.spiritstones.offline.server;

import android.content.Context;
import android.content.SharedPreferences;

/** Persisted requested mode with fail-safe LOCAL_ONLY active state on process restart. */
public final class ModeController {
    public enum Mode { LOCAL_ONLY, HOST, JOIN }
    private static final String PREFS="server_settings",KEY="federation_requested_mode";
    private static volatile Mode active=Mode.LOCAL_ONLY;
    private ModeController(){}
    public static synchronized Mode initialize(Context context){active=Mode.LOCAL_ONLY;return active;}
    public static synchronized Mode active(){return active;}
    public static synchronized Mode requested(Context context){try{return Mode.valueOf(context.getSharedPreferences(PREFS,Context.MODE_PRIVATE).getString(KEY,Mode.LOCAL_ONLY.name()));}catch(Exception ignored){return Mode.LOCAL_ONLY;}}
    public static synchronized void commit(Context context,Mode mode){if(mode==null)mode=Mode.LOCAL_ONLY;if(!context.getSharedPreferences(PREFS,Context.MODE_PRIVATE).edit().putString(KEY,mode.name()).commit())throw new IllegalStateException("Cannot persist mode");active=mode;}
    public static synchronized void failSafeLocal(Context context){active=Mode.LOCAL_ONLY;context.getSharedPreferences(PREFS,Context.MODE_PRIVATE).edit().putString(KEY,Mode.LOCAL_ONLY.name()).commit();}
    public static String label(Context context){Mode value=active;return value==Mode.LOCAL_ONLY?"LOCAL_ONLY (Private Offline; federation stopped)":value.name()+" (Wi-Fi federation)";}
}
