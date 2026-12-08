.class public final Lone/me/privlab/GitHubUpdate;
.super Ljava/lang/Object;
.source "GitHubUpdate.smali"

# In-app self-update truth source: the latest GitHub release tag. latestVersion()
# is called from the updater's availability check (cxg) where its return value is
# parsed as the "server version" and compared with the installed one:
#   installed tag == latest tag  -> "0.0.0"  (not newer, no update banner)
#   installed tag != latest tag  -> "99.0.0" (newer, update offered)
#   network failure              -> "0.0.0" (no banner, fail closed)
# __RELEASE_TAG__ is substituted at build time by scripts/update_patch.py.

.field public static final API:Ljava/lang/String; = "https://api.github.com/repos/Wgis/MAX-Privacy/releases/latest"

.field public static final TAG:Ljava/lang/String; = "__RELEASE_TAG__"


.method public constructor <init>()V
    .locals 0

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method

.method public static latestVersion()Ljava/lang/String;
    .locals 5

    :try_start_0
    sget-object v1, Lone/me/privlab/GitHubUpdate;->API:Ljava/lang/String;

    new-instance v0, Ljava/net/URL;

    invoke-direct {v0, v1}, Ljava/net/URL;-><init>(Ljava/lang/String;)V

    invoke-virtual {v0}, Ljava/net/URL;->openConnection()Ljava/net/URLConnection;

    move-result-object v0

    check-cast v0, Ljava/net/HttpURLConnection;

    const/16 v2, 0xbb8

    invoke-virtual {v0, v2}, Ljava/net/HttpURLConnection;->setConnectTimeout(I)V

    invoke-virtual {v0, v2}, Ljava/net/HttpURLConnection;->setReadTimeout(I)V

    const-string v2, "User-Agent"

    const-string v3, "MAX-Privacy"

    invoke-virtual {v0, v2, v3}, Ljava/net/HttpURLConnection;->setRequestProperty(Ljava/lang/String;Ljava/lang/String;)V

    invoke-virtual {v0}, Ljava/net/HttpURLConnection;->getInputStream()Ljava/io/InputStream;

    move-result-object v1

    new-instance v2, Ljava/io/ByteArrayOutputStream;

    invoke-direct {v2}, Ljava/io/ByteArrayOutputStream;-><init>()V

    const/16 v3, 0x1000

    new-array v3, v3, [B

    const/4 v4, 0x0

    :goto_read
    invoke-virtual {v1, v3}, Ljava/io/InputStream;->read([B)I

    move-result v0

    if-lez v0, :cond_read_done

    invoke-virtual {v2, v3, v4, v0}, Ljava/io/ByteArrayOutputStream;->write([BII)V

    goto :goto_read

    :cond_read_done
    invoke-virtual {v1}, Ljava/io/InputStream;->close()V

    const-string v0, "UTF-8"

    invoke-virtual {v2, v0}, Ljava/io/ByteArrayOutputStream;->toString(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v1

    const-string v2, "\"tag_name\""

    invoke-virtual {v1, v2}, Ljava/lang/String;->indexOf(Ljava/lang/String;)I

    move-result v2

    if-gez v2, :cond_tag_found

    const-string v0, "0.0.0"

    return-object v0

    :cond_tag_found
    const/16 v3, 0x22

    invoke-virtual {v1, v3, v2}, Ljava/lang/String;->indexOf(II)I

    move-result v3

    add-int/lit8 v3, v3, 0x1

    invoke-virtual {v1, v3, v2}, Ljava/lang/String;->indexOf(II)I

    move-result v4

    invoke-virtual {v1, v3, v4}, Ljava/lang/String;->substring(II)Ljava/lang/String;

    move-result-object v1

    sget-object v2, Lone/me/privlab/GitHubUpdate;->TAG:Ljava/lang/String;

    invoke-virtual {v1, v2}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v2

    if-eqz v2, :cond_new_release

    const-string v0, "0.0.0"

    return-object v0

    :cond_new_release
    const-string v0, "99.0.0"

    return-object v0

    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    :catchall_0
    move-exception v0

    const-string v0, "0.0.0"

    return-object v0
.end method
