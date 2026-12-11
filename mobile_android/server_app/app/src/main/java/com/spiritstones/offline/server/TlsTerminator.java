package com.spiritstones.offline.server;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.content.Context;
import android.content.SharedPreferences;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.io.File;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.security.auth.x500.X500Principal;

/** Per-install Keystore TLS front end for the private Python loopback server. */
public final class TlsTerminator {
    private static final String ALIAS="spirit_stones_local_tls_rsa_v3",ROTATION_PREFIX=ALIAS+"_rotation_",PREFS="tls_identity",PREF_ALIAS="alias",PREF_FP="fingerprint";
    private static final String[] CONTROLLED_ALIASES={"spirit_stones_local_tls_v1","spirit_stones_local_tls_ec_v2",ALIAS};
    private static final int MAX_HEADER=64*1024,MAX_BODY=1024*1024,MAX_RESPONSE=8*1024*1024;
    private static ExecutorService workers;
    private static final Set<Socket> ACTIVE=ConcurrentHashMap.newKeySet();
    private static volatile SSLServerSocket listener;private static volatile Thread thread;private static volatile String fingerprint="";private static volatile String proxySecret="";private static volatile int generation;
    private TlsTerminator(){}

    public static synchronized void start(Context app,String secret,boolean allowFreshIdentity)throws Exception{if(listener!=null)throw new IllegalStateException("TLS listener already running");proxySecret=secret;int run=++generation;SSLContext context=context(app,allowFreshIdentity);SSLServerSocket created=(SSLServerSocket)context.getServerSocketFactory().createServerSocket(BuildConfig.TLS_PORT,32,InetAddress.getByName("127.0.0.1"));created.setNeedClientAuth(false);listener=created;workers=Executors.newFixedThreadPool(4);thread=new Thread(()->loop(run,created),"spirit-tls-terminator");thread.setDaemon(true);thread.start();}
    public static boolean stop(){Thread current;ExecutorService pool;SSLServerSocket value;synchronized(TlsTerminator.class){++generation;value=listener;current=thread;pool=workers;proxySecret="";}if(value!=null)try{value.close();}catch(Exception ignored){}for(Socket socket:ACTIVE)try{socket.close();}catch(Exception ignored){}if(pool!=null)pool.shutdownNow();if(current!=null&&current!=Thread.currentThread())try{current.join(5000);}catch(InterruptedException e){Thread.currentThread().interrupt();}boolean poolDone=pool==null||pool.isTerminated();if(pool!=null&&!poolDone)try{poolDone=pool.awaitTermination(5,TimeUnit.SECONDS);}catch(InterruptedException e){Thread.currentThread().interrupt();poolDone=false;}boolean threadDone=current==null||!current.isAlive();boolean stopped=threadDone&&poolDone&&ACTIVE.isEmpty();synchronized(TlsTerminator.class){if(stopped&&listener==value&&thread==current&&workers==pool){listener=null;thread=null;workers=null;}else if(!stopped)android.util.Log.e("SpiritTls","TLS stop incomplete; ownership retained");}return stopped;}
    public static synchronized boolean isStopped(){return listener==null&&thread==null&&(workers==null||workers.isTerminated())&&ACTIVE.isEmpty();}
    public static String getFingerprint(){return fingerprint;}
    static void pinLoopbackConnection(HttpsURLConnection connection) throws Exception {
        final String expected = fingerprint;
        if (expected.isEmpty() || !"127.0.0.1".equals(connection.getURL().getHost())) {
            throw new SecurityException("Local TLS identity is unavailable");
        }
        TrustManager[] roots = {new X509TrustManager() {
            @Override public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
            @Override public void checkClientTrusted(X509Certificate[] chain, String authType)
                    throws CertificateException {
                throw new CertificateException("Unexpected client certificate");
            }
            @Override public void checkServerTrusted(X509Certificate[] chain, String authType)
                    throws CertificateException {
                if (chain == null || chain.length == 0) {
                    throw new CertificateException("Missing local TLS certificate");
                }
                chain[0].checkValidity();
                try {
                    String actual = hex(MessageDigest.getInstance("SHA-256").digest(chain[0].getEncoded()));
                    if (!MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII),
                            actual.getBytes(StandardCharsets.US_ASCII))) {
                        throw new CertificateException("Local TLS certificate changed");
                    }
                } catch (java.security.NoSuchAlgorithmException error) {
                    throw new CertificateException("SHA-256 unavailable", error);
                }
            }
        }};
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, roots, null);
        connection.setSSLSocketFactory(context.getSocketFactory());
        connection.setHostnameVerifier((host, session) -> "127.0.0.1".equals(host));
        connection.setInstanceFollowRedirects(false);
    }
    private static void loop(int run,SSLServerSocket server){while(run==generation&&!server.isClosed())try{SSLSocket socket=(SSLSocket)server.accept();ExecutorService pool=workers;if(run!=generation||pool==null){socket.close();break;}ACTIVE.add(socket);pool.execute(()->handle(run,socket));}catch(Exception error){if(run==generation&&!server.isClosed())android.util.Log.e("SpiritTls","Accept failed",error);}}
    private static void handle(int run,SSLSocket client){
        String secret=proxySecret;
        try{
            if(run!=generation)throw new java.io.InterruptedIOException();
            client.setSoTimeout(10000);client.startHandshake();InputStream in=client.getInputStream();byte[] header=readHeader(in);
            String text=new String(header,StandardCharsets.ISO_8859_1);String[] lines=text.split("\\r\\n");String[] request=lines[0].split(" ");
            if(request.length<2)throw new SecurityException("Malformed request");String path=request[1];int length=0;String capability="";StringBuilder forwarded=new StringBuilder(lines[0]).append("\r\n");
            for(int i=1;i<lines.length;i++){String lower=lines[i].toLowerCase(Locale.US);if(lower.startsWith("content-length:")){length=Integer.parseInt(lines[i].split(":",2)[1].trim());forwarded.append(lines[i]).append("\r\n");}else if(lower.startsWith("x-spirit-capability:"))capability=lines[i].split(":",2)[1].trim();else if(!lower.startsWith("x-spirit-proxy-auth:"))forwarded.append(lines[i]).append("\r\n");}
            if(length<0||length>MAX_BODY)throw new SecurityException("Body too large");if(run!=generation||!TokenAuthority.verifyToken(capability,path))throw new SecurityException("Capability denied");byte[] body=readExact(in,length);forwarded.append("X-Spirit-Proxy-Auth: ").append(secret).append("\r\nConnection: close\r\n\r\n");
            Socket upstream=new Socket();ACTIVE.add(upstream);
            try{upstream.connect(new java.net.InetSocketAddress("127.0.0.1",BuildConfig.PYTHON_PORT),3000);upstream.setSoTimeout(15000);OutputStream out=upstream.getOutputStream();out.write(forwarded.toString().getBytes(StandardCharsets.ISO_8859_1));out.write(body);out.flush();byte[] response=readBounded(upstream.getInputStream(),MAX_RESPONSE);if(run==generation)client.getOutputStream().write(response);}
            finally{ACTIVE.remove(upstream);try{upstream.close();}catch(Exception ignored){}}
        }catch(SecurityException denied){if(run==generation)sendError(client,"Unauthorized local client");}catch(Exception error){if(run==generation)sendError(client,"Local server unavailable");}finally{ACTIVE.remove(client);try{client.close();}catch(Exception ignored){}}
    }
    private static byte[] readHeader(InputStream in)throws Exception{ByteArrayOutputStream out=new ByteArrayOutputStream();int state=0;while(out.size()<MAX_HEADER){int value=in.read();if(value<0)throw new java.io.EOFException();out.write(value);state=(state==0&&value=='\r')?1:(state==1&&value=='\n')?2:(state==2&&value=='\r')?3:(state==3&&value=='\n')?4:0;if(state==4)return out.toByteArray();}throw new SecurityException("Header too large");}
    private static byte[] readExact(InputStream in,int size)throws Exception{byte[] value=new byte[size];int offset=0;while(offset<size){int count=in.read(value,offset,size-offset);if(count<0)throw new java.io.EOFException();offset+=count;}return value;}
    private static byte[] readBounded(InputStream in,int max)throws Exception{ByteArrayOutputStream out=new ByteArrayOutputStream();byte[] data=new byte[8192];int count;while((count=in.read(data))>=0){if(out.size()+count>max)throw new SecurityException("Response too large");out.write(data,0,count);}return out.toByteArray();}
    private static void sendError(Socket socket,String message){try{byte[] body=("{\"error\":\""+message+"\",\"data\":{}}").getBytes(StandardCharsets.UTF_8);socket.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "+body.length+"\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));socket.getOutputStream().write(body);}catch(Exception ignored){}}
    private static SSLContext context(Context app,boolean allowFreshIdentity)throws Exception{KeyStore store=KeyStore.getInstance("AndroidKeyStore");store.load(null);SharedPreferences prefs=app.getSharedPreferences(PREFS,Context.MODE_PRIVATE);String recordedAlias=prefs.getString(PREF_ALIAS,""),recordedFp=prefs.getString(PREF_FP,"");boolean established=!recordedAlias.isEmpty()||!recordedFp.isEmpty();if(established&&(recordedAlias.isEmpty()||recordedFp.isEmpty()||!store.containsAlias(recordedAlias)))throw new SecurityException("TLS identity unavailable; explicit rotation and client repin required");if(!established&&!store.containsAlias(ALIAS)){boolean upgrading=!allowFreshIdentity;for(String old:CONTROLLED_ALIASES)if(!ALIAS.equals(old)&&store.containsAlias(old))upgrading=true;if(upgrading)throw new SecurityException("Legacy TLS identity needs explicit rotation and client repin");generateIdentity(ALIAS);store.load(null);}String activeAlias=established?recordedAlias:ALIAS;String actualFp=identityFingerprint(store,activeAlias);if(established&&!MessageDigest.isEqual(recordedFp.getBytes(StandardCharsets.US_ASCII),actualFp.getBytes(StandardCharsets.US_ASCII)))throw new SecurityException("TLS identity fingerprint changed unexpectedly");if(!established&&!prefs.edit().putString(PREF_ALIAS,activeAlias).putString(PREF_FP,actualFp).commit())throw new SecurityException("TLS identity metadata unavailable");SSLContext result=contextForAlias(store,activeAlias);fingerprint=actualFp;return result;}
    private static void generateIdentity(String alias)throws Exception{KeyPairGenerator generator=KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA,"AndroidKeyStore");long now=System.currentTimeMillis();generator.initialize(new KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_SIGN|KeyProperties.PURPOSE_VERIFY|KeyProperties.PURPOSE_DECRYPT).setKeySize(2048).setDigests(KeyProperties.DIGEST_NONE,KeyProperties.DIGEST_SHA256,KeyProperties.DIGEST_SHA384,KeyProperties.DIGEST_SHA512).setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE,KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1).setCertificateSubject(new X500Principal("CN=Spirit Stones Local Server")).setCertificateSerialNumber(new BigInteger(128,new SecureRandom()).abs()).setCertificateNotBefore(new Date(now-86400000L)).setCertificateNotAfter(new Date(now+315360000000L)).build());generator.generateKeyPair();}
    private static String identityFingerprint(KeyStore store,String alias)throws Exception{Certificate certificate=store.getCertificate(alias);java.security.Key key=store.getKey(alias,null);if(certificate==null||!(key instanceof PrivateKey))throw new SecurityException("TLS identity is incomplete; explicit rotation and client repin required");return hex(MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded()));}
    private static SSLContext contextForAlias(KeyStore store,String alias)throws Exception{java.security.Key rawKey=store.getKey(alias,null);Certificate[] rawChain=store.getCertificateChain(alias);if(!(rawKey instanceof PrivateKey)||rawChain==null||rawChain.length==0)throw new SecurityException("TLS identity is incomplete; explicit rotation and client repin required");X509Certificate[] chain=new X509Certificate[rawChain.length];for(int i=0;i<rawChain.length;i++){if(!(rawChain[i] instanceof X509Certificate))throw new SecurityException("TLS certificate chain is not X509");chain[i]=(X509Certificate)rawChain[i];}SSLContext result=SSLContext.getInstance("TLS");result.init(new KeyManager[]{new AliasKeyManager(alias,(PrivateKey)rawKey,chain)},null,new SecureRandom());return result;}
    interface RotationFaultInjector{void at(String step)throws Exception;}private static volatile RotationFaultInjector rotationFaultInjector;static void setRotationFaultInjectorForTest(RotationFaultInjector value){rotationFaultInjector=value;}private static void rotationPoint(String step)throws Exception{RotationFaultInjector value=rotationFaultInjector;if(value!=null)value.at(step);}
    public static synchronized void rotateIdentity(Context app)throws Exception{if(!isStopped())throw new IllegalStateException("Stop server before TLS rotation");KeyStore store=KeyStore.getInstance("AndroidKeyStore");store.load(null);SharedPreferences prefs=app.getSharedPreferences(PREFS,Context.MODE_PRIVATE);String oldAlias=prefs.getString(PREF_ALIAS,""),oldFp=prefs.getString(PREF_FP,"");if(oldAlias.isEmpty()||oldFp.isEmpty()||!store.containsAlias(oldAlias))throw new SecurityException("Current TLS identity unavailable; rotation refused");identityFingerprint(store,oldAlias);String candidate=ROTATION_PREFIX+Long.toHexString(System.currentTimeMillis())+"_"+Integer.toHexString(new SecureRandom().nextInt());boolean committed=false;try{generateIdentity(candidate);rotationPoint("GENERATED");store.load(null);String candidateFp=identityFingerprint(store,candidate);contextForAlias(store,candidate);rotationPoint("VALIDATED");rotationPoint("BEFORE_COMMIT");if(!prefs.edit().putString(PREF_ALIAS,candidate).putString(PREF_FP,candidateFp).commit())throw new SecurityException("Cannot commit TLS identity metadata");committed=true;fingerprint=candidateFp;rotationPoint("AFTER_COMMIT");rotationPoint("BEFORE_DELETE_OLD");if(!oldAlias.equals(candidate)&&store.containsAlias(oldAlias))store.deleteEntry(oldAlias);}catch(Exception error){if(!committed&&store.containsAlias(candidate))store.deleteEntry(candidate);if(!committed){fingerprint=oldFp;if(!prefs.edit().putString(PREF_ALIAS,oldAlias).putString(PREF_FP,oldFp).commit())error.addSuppressed(new SecurityException("Cannot restore TLS identity metadata"));}throw error;}}
    private static final class AliasKeyManager extends X509ExtendedKeyManager{private final String alias;private final PrivateKey key;private final X509Certificate[] chain;AliasKeyManager(String selectedAlias,PrivateKey selectedKey,X509Certificate[] selectedChain){alias=selectedAlias;key=selectedKey;chain=selectedChain.clone();}public String chooseServerAlias(String k,Principal[]i,Socket s){return alias;}public String chooseEngineServerAlias(String k,Principal[]i,SSLEngine e){return alias;}public X509Certificate[]getCertificateChain(String a){return alias.equals(a)?chain.clone():null;}public PrivateKey getPrivateKey(String a){return alias.equals(a)?key:null;}public String[]getClientAliases(String k,Principal[]i){return null;}public String chooseClientAlias(String[]k,Principal[]i,Socket s){return null;}public String[]getServerAliases(String k,Principal[]i){return new String[]{alias};}}
    private static String hex(byte[] bytes){StringBuilder value=new StringBuilder();for(byte b:bytes)value.append(String.format("%02x",b));return value.toString();}
}
