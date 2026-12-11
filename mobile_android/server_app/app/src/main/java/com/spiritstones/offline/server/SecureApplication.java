package com.spiritstones.offline.server;

import android.app.Application;
import android.os.Process;
import android.util.Base64;

import com.chaquo.python.Python;
import com.chaquo.python.android.AndroidPlatform;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Iterator;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public final class SecureApplication extends Application {
    private static final Object INITIALIZE_LOCK=new Object();
    private static volatile boolean integrityReady;
    private static volatile String integrityError="Not validated";
    private static File payloadDir;

    @Override public void onCreate() {
        super.onCreate();
        initialize(this);
    }
    public static void initialize(android.content.Context context) {
        synchronized(INITIALIZE_LOCK) {
            if(integrityReady)return;
            android.content.Context app=context.getApplicationContext();
            ModeController.initialize(app);
            try {
                JSONObject manifest=new JSONObject(readAsset(app,"security/payload_runtime_manifest.json"));
                if(manifest.optInt("format")!=1)throw new SecurityException("Unsupported payload manifest");
                verifyAssets(app,manifest.getJSONObject("assets"));
                verifyNative(app,manifest.getJSONObject("nativeLibraries"));
                payloadDir=extractAndVerify(app,manifest);
                if(!TokenAuthority.selfTest())throw new SecurityException("Keystore capability self-test failed");
                if(!Python.isStarted())Python.start(new AndroidPlatform(app));
                integrityReady=true;integrityError="";
            } catch(Throwable error) {
                integrityReady=false;integrityError=error.getClass().getSimpleName()+": "+error.getMessage();
            }
        }
    }
    public static boolean isIntegrityReady(){return integrityReady;}
    public static String getIntegrityError(){return integrityError;}
    public static File getPayloadDir(){if(!integrityReady)throw new SecurityException(integrityError);return payloadDir;}

    private static void verifyAssets(android.content.Context app,JSONObject expected)throws Exception{Iterator<String> names=expected.keys();while(names.hasNext()){String name=names.next();if(!shaAsset(app,name).equalsIgnoreCase(expected.getString(name)))throw new SecurityException("Asset hash mismatch: "+name);}}
    private static void verifyNative(
            android.content.Context app, JSONObject all) throws Exception {
        // The device ABI list is not the selected process ABI. In particular,
        // an x86_64 emulator can expose ARM ABIs for translation, while this
        // process is loading the x86_64 copies from nativeLibraryDir. Bind the
        // integrity manifest to the ABI directory Android actually chose.
        String processAbi = selectedNativeAbi(app, all);
        JSONObject expected = all.optJSONObject(processAbi);
        if (expected == null) {
            throw new SecurityException(
                    "Unsupported process ABI: " + processAbi);
        }
        File dir = new File(app.getApplicationInfo().nativeLibraryDir);
        Iterator<String> names = expected.keys();
        while (names.hasNext()) {
            String name = names.next();
            File file = new File(dir, name);
            if (!file.isFile()
                    || !sha(file).equalsIgnoreCase(
                            expected.getString(name))) {
                throw new SecurityException(
                        "Runtime hash mismatch: " + name);
            }
        }
    }
    private static String selectedNativeAbi(android.content.Context app, JSONObject all) {
        File directory = new File(app.getApplicationInfo().nativeLibraryDir);
        String path = directory.getAbsolutePath().replace('\\', '/');
        for (String abi : new String[]{"arm64-v8a", "armeabi-v7a", "x86_64", "x86"}) {
            if (path.endsWith("/" + abi) && all.optJSONObject(abi) != null) return abi;
        }
        // Some older Android package layouts use arm/arm64 directory aliases.
        if (path.endsWith("/arm") && all.optJSONObject("armeabi-v7a") != null) return "armeabi-v7a";
        if (path.endsWith("/arm64") && all.optJSONObject("arm64-v8a") != null) return "arm64-v8a";
        // A few OEM layouts conceal the ABI in nativeLibraryDir. Only then use
        // Android's ordered ABI list, constrained by the actual process width.
        for (String abi : android.os.Build.SUPPORTED_ABIS) {
            boolean abi64 = "arm64-v8a".equals(abi) || "x86_64".equals(abi);
            if (Process.is64Bit() == abi64 && all.optJSONObject(abi) != null) return abi;
        }
        throw new SecurityException("Unsupported selected native ABI");
    }
    private static File extractAndVerify(android.content.Context app,JSONObject manifest)throws Exception{String archiveHash=manifest.getJSONObject("assets").getString("security/server_payload.zip");File root=new File(app.getFilesDir(),"verified_payload/"+archiveHash.substring(0,16));if(!root.isDirectory()){File temp=new File(app.getCacheDir(),"payload_extract");deleteTree(temp);temp.mkdirs();try(ZipInputStream zip=new ZipInputStream(app.getAssets().open("security/server_payload.zip"))){ZipEntry entry;byte[] data=new byte[8192];while((entry=zip.getNextEntry())!=null){File out=new File(temp,entry.getName()).getCanonicalFile();if(!out.getPath().startsWith(temp.getCanonicalPath()+File.separator))throw new SecurityException("Unsafe payload path");if(entry.isDirectory()){out.mkdirs();continue;}out.getParentFile().mkdirs();try(FileOutputStream stream=new FileOutputStream(out)){int count;while((count=zip.read(data))>=0)stream.write(data,0,count);}}}root.getParentFile().mkdirs();if(!temp.renameTo(root))throw new IllegalStateException("Cannot commit verified payload");}JSONArray rows=manifest.getJSONArray("payload");for(int i=0;i<rows.length();i++){JSONObject row=rows.getJSONObject(i);File file=new File(root,row.getString("path"));if(file.length()!=row.getLong("bytes")||!sha(file).equalsIgnoreCase(row.getString("sha256")))throw new SecurityException("Payload hash mismatch: "+row.getString("path"));}return root;}
    private static String readAsset(android.content.Context app,String name)throws Exception{try(InputStream in=app.getAssets().open(name)){byte[] data=new byte[8192];java.io.ByteArrayOutputStream out=new java.io.ByteArrayOutputStream();int count;while((count=in.read(data))>=0)out.write(data,0,count);return out.toString("UTF-8");}}
    private static String shaAsset(android.content.Context app,String name)throws Exception{try(InputStream in=app.getAssets().open(name)){return sha(in);}}
    private static String sha(File file)throws Exception{try(InputStream in=new java.io.FileInputStream(file)){return sha(in);}}
    private static String sha(InputStream in)throws Exception{MessageDigest md=MessageDigest.getInstance("SHA-256");byte[] data=new byte[8192];int count;while((count=in.read(data))>=0)md.update(data,0,count);StringBuilder out=new StringBuilder();for(byte b:md.digest())out.append(String.format("%02x",b));return out.toString();}
    private static void deleteTree(File file){if(file.isDirectory()){File[] rows=file.listFiles();if(rows!=null)for(File child:rows)deleteTree(child);}file.delete();}
}
