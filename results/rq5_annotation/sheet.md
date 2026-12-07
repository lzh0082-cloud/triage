# RQ5 annotation sheet: alerts whose flow passes a sanitizer-like method in another file

Fill in `labels.csv`, one row per alert:

- `sanitizer_effective`: does the sanitizer-like method, as called on this flow, stop the attack for this sink? `yes` / `partly` (blocks some payloads only) / `no` / `unclear`.
- `alert_label`: is the alert itself a real vulnerability in this version? `TP` / `FP` / `unclear`.
- `confidence`: `high` / `medium` / `low`.
- `notes`: the reason in one sentence (e.g. the payload that still gets through).

Code is shown with line numbers; `>` marks the sink line. Both Spark versions are the vulnerable versions of their CVEs (CVE-2016-9177, CVE-2018-9159).


## A01  ESAPI__esapi-java-legacy_CVE-2022-23457_2.2.3.1

- Rule: `java/xss`  Sink: `src/test/java/org/owasp/esapi/http/MockFilterChain.java:42`
- CodeQL message: Cross-site scripting vulnerability due to a [user-provided value](1).
Cross-site scripting vulnerability due to a [user-provided value](2).
- Sanitizer-like steps: canonicalize, getValid, getValidInput

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/org/owasp/esapi/filters/SecurityWrapperRequest.java:617  getRequestURI(...) : String
  src/main/java/org/owasp/esapi/filters/SecurityWrapperRequest.java:621  uri : String
  src/main/java/org/owasp/esapi/reference/DefaultValidator.java:191  input : String
  src/main/java/org/owasp/esapi/reference/DefaultValidator.java:192  input : String
  src/main/java/org/owasp/esapi/reference/DefaultValidator.java:209  input : String
  src/main/java/org/owasp/esapi/reference/DefaultValidator.java:221  input : String
  src/main/java/org/owasp/esapi/reference/validation/StringValidationRule.java:262  input : String
  src/main/java/org/owasp/esapi/reference/validation/StringValidationRule.java:289  data : String
* src/main/java/org/owasp/esapi/reference/DefaultValidator.java:221  getValid(...) : String
* src/main/java/org/owasp/esapi/reference/DefaultValidator.java:192  getValidInput(...) : String
* src/main/java/org/owasp/esapi/filters/SecurityWrapperRequest.java:621  getValidInput(...) : String
  src/main/java/org/owasp/esapi/filters/SecurityWrapperRequest.java:625  clean : String
  src/test/java/org/owasp/esapi/http/MockFilterChain.java:42  getRequestURI(...) : String
  src/test/java/org/owasp/esapi/http/MockFilterChain.java:42  ... + ...
```

Sanitizer-like methods: `canonicalize` (code: M01), `getValid` (code: M02), `getValidInput` (code: M03); their code is in the appendix.

Sink:

```java
    36       * @param response
    37       * @throws java.io.IOException
    38       * @throws javax.servlet.ServletException
    39       */
    40      public void doFilter( ServletRequest request, ServletResponse response ) throws IOException, ServletException {
    41      	System.out.println( "CHAIN received " + request.getClass().getName() + " and is issuing " + response.getClass().getName() );
>   42         	response.getOutputStream().println( "   This is the body of a response for " +  ((HttpServletRequest)request).getRequestURI() );
    43             	((HttpServletResponse)response).addCookie( new Cookie( "name", "value" ) );
    44      }
    45  
    46  }
```

## A02  perwendel__spark_CVE-2016-9177_2.5.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/AbstractFileResolvingResource.java:112`
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical, cleanPath

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ExternalResourceHandler.java:59  path : String
  src/main/java/spark/resource/ExternalResourceHandler.java:65  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ExternalResourceHandler.java:65  canonical(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:67  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ExternalResourceHandler.java:67  addPaths(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:69  addedPath : String
  src/main/java/spark/resource/ExternalResource.java:39  path : String
  src/main/java/spark/resource/ExternalResource.java:40  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
* src/main/java/spark/resource/ExternalResource.java:40  cleanPath(...) : String
  src/main/java/spark/resource/ExternalResource.java:40  new File(...) : File
  src/main/java/spark/resource/ExternalResource.java:40  this <.field> [post update] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:39  parameter this [Return] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:69  new ExternalResource(...) : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:80  ...?...:... : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractResourceHandler.java:59  getResource(...) : ExternalResource [file] : File
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:86  getResource(...) : ExternalResource [file] : File
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:88  resource : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:106  parameter this : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:111  this <.method> : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:44  parameter this : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:45  this <.method> : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:77  parameter this : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:78  this <.field> : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:78  file : File
  src/main/java/spark/resource/ExternalResource.java:78  toURI(...) : URI
  src/main/java/spark/resource/ExternalResource.java:78  toURL(...) : URL
  src/main/java/spark/resource/AbstractFileResolvingResource.java:45  getURL(...) : URL
  src/main/java/spark/resource/AbstractFileResolvingResource.java:46  url : URL
  src/main/java/spark/utils/ResourceUtils.java:210  resourceUrl : URL
  src/main/java/spark/utils/ResourceUtils.java:222  resourceUrl : URL
  src/main/java/spark/utils/ResourceUtils.java:222  getFile(...) : String
  src/main/java/spark/utils/ResourceUtils.java:222  new File(...) : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:46  getFile(...) : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:111  getFile(...) : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:112  file
```

Sanitizer-like methods: `canonical` (code: M04), `cleanPath` (code: M05); their code is in the appendix.

Sink:

```java
   106      public boolean isReadable() {
   107          try {
   108              URL url = getURL();
   109              if (ResourceUtils.isFileURL(url)) {
   110                  // Proceed with file system resolution...
   111                  File file = getFile();
>  112                  return (file.canRead() && !file.isDirectory());
   113              } else {
   114                  return true;
   115              }
   116          } catch (IOException ex) {
   117              return false;
   118          }
```

## A03  perwendel__spark_CVE-2016-9177_2.5.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/AbstractFileResolvingResource.java:112`
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical, cleanPath

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ExternalResourceHandler.java:59  path : String
  src/main/java/spark/resource/ExternalResourceHandler.java:65  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ExternalResourceHandler.java:65  canonical(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:67  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ExternalResourceHandler.java:67  addPaths(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:69  addedPath : String
  src/main/java/spark/resource/ExternalResource.java:39  path : String
  src/main/java/spark/resource/ExternalResource.java:40  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
* src/main/java/spark/resource/ExternalResource.java:40  cleanPath(...) : String
  src/main/java/spark/resource/ExternalResource.java:40  new File(...) : File
  src/main/java/spark/resource/ExternalResource.java:40  this <.field> [post update] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:39  parameter this [Return] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:69  new ExternalResource(...) : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:80  ...?...:... : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractResourceHandler.java:59  getResource(...) : ExternalResource [file] : File
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:86  getResource(...) : ExternalResource [file] : File
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:88  resource : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:106  parameter this : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:111  this <.method> : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:44  parameter this : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:45  this <.method> : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:77  parameter this : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:78  this <.field> : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:78  file : File
  src/main/java/spark/resource/ExternalResource.java:78  toURI(...) : URI
  src/main/java/spark/resource/ExternalResource.java:78  toURL(...) : URL
  src/main/java/spark/resource/AbstractFileResolvingResource.java:45  getURL(...) : URL
  src/main/java/spark/resource/AbstractFileResolvingResource.java:46  url : URL
  src/main/java/spark/utils/ResourceUtils.java:210  resourceUrl : URL
  src/main/java/spark/utils/ResourceUtils.java:222  resourceUrl : URL
  src/main/java/spark/utils/ResourceUtils.java:222  getFile(...) : String
  src/main/java/spark/utils/ResourceUtils.java:222  new File(...) : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:46  getFile(...) : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:111  getFile(...) : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:112  file
```

Sanitizer-like methods: `canonical` (code: M04), `cleanPath` (code: M05); their code is in the appendix.

Sink:

```java
   106      public boolean isReadable() {
   107          try {
   108              URL url = getURL();
   109              if (ResourceUtils.isFileURL(url)) {
   110                  // Proceed with file system resolution...
   111                  File file = getFile();
>  112                  return (file.canRead() && !file.isDirectory());
   113              } else {
   114                  return true;
   115              }
   116          } catch (IOException ex) {
   117              return false;
   118          }
```

## A04  perwendel__spark_CVE-2016-9177_2.5.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/ExternalResource.java:52`
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ExternalResourceHandler.java:59  path : String
  src/main/java/spark/resource/ExternalResourceHandler.java:65  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ExternalResourceHandler.java:65  canonical(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:67  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ExternalResourceHandler.java:67  addPaths(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:69  addedPath : String
  src/main/java/spark/resource/ExternalResource.java:39  path : String
  src/main/java/spark/resource/ExternalResource.java:40  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ExternalResource.java:40  cleanPath(...) : String
  src/main/java/spark/resource/ExternalResource.java:40  new File(...) : File
  src/main/java/spark/resource/ExternalResource.java:40  this <.field> [post update] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:39  parameter this [Return] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:69  new ExternalResource(...) : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:71  resource : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:51  parameter this : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:52  this <.field> : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:52  file
```

Sanitizer-like methods: `canonical` (code: M04); their code is in the appendix.

Sink:

```java
    46       *
    47       * @return true if and only if the file denoted by this
    48       * abstract pathname exists and is a directory;
    49       * false otherwise
    50       */
    51      public boolean isDirectory() {
>   52          return file.isDirectory();
    53      }
    54  
    55      @Override
    56      public boolean exists() {
    57          return file.exists();
    58      }
```

## A05  perwendel__spark_CVE-2016-9177_2.5.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/ExternalResource.java:57`
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ExternalResourceHandler.java:59  path : String
  src/main/java/spark/resource/ExternalResourceHandler.java:65  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ExternalResourceHandler.java:65  canonical(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:67  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ExternalResourceHandler.java:67  addPaths(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:69  addedPath : String
  src/main/java/spark/resource/ExternalResource.java:39  path : String
  src/main/java/spark/resource/ExternalResource.java:40  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ExternalResource.java:40  cleanPath(...) : String
  src/main/java/spark/resource/ExternalResource.java:40  new File(...) : File
  src/main/java/spark/resource/ExternalResource.java:40  this <.field> [post update] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:39  parameter this [Return] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:69  new ExternalResource(...) : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:71  resource : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:56  parameter this : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:57  this <.field> : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:57  file
```

Sanitizer-like methods: `canonical` (code: M04); their code is in the appendix.

Sink:

```java
    51      public boolean isDirectory() {
    52          return file.isDirectory();
    53      }
    54  
    55      @Override
    56      public boolean exists() {
>   57          return file.exists();
    58      }
    59  
    60      @Override
    61      public String getDescription() {
    62          return "external resource [" + file.getAbsolutePath() + "]";
    63      }
```

## A06  perwendel__spark_CVE-2016-9177_2.5.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/ExternalResource.java:67`
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ExternalResourceHandler.java:59  path : String
  src/main/java/spark/resource/ExternalResourceHandler.java:65  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ExternalResourceHandler.java:65  canonical(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:67  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ExternalResourceHandler.java:67  addPaths(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:69  addedPath : String
  src/main/java/spark/resource/ExternalResource.java:39  path : String
  src/main/java/spark/resource/ExternalResource.java:40  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ExternalResource.java:40  cleanPath(...) : String
  src/main/java/spark/resource/ExternalResource.java:40  new File(...) : File
  src/main/java/spark/resource/ExternalResource.java:40  this <.field> [post update] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:39  parameter this [Return] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:69  new ExternalResource(...) : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:80  ...?...:... : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractResourceHandler.java:59  getResource(...) : ExternalResource [file] : File
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:86  getResource(...) : ExternalResource [file] : File
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:92  resource : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:66  parameter this : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:67  this <.field> : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:67  file
```

Sanitizer-like methods: `canonical` (code: M04); their code is in the appendix.

Sink:

```java
    61      public String getDescription() {
    62          return "external resource [" + file.getAbsolutePath() + "]";
    63      }
    64  
    65      @Override
    66      public InputStream getInputStream() throws IOException {
>   67          return new FileInputStream(file);
    68      }
    69  
    70      /**
    71       * This implementation returns a URL for the underlying class path resource.
    72       *
    73       * @see java.lang.ClassLoader#getResource(String)
```

## A07  perwendel__spark_CVE-2016-9177_2.5.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/ClassPathResource.java:120`
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:60  path : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:66  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ClassPathResourceHandler.java:66  canonical(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:68  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:68  addPaths(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:70  addedPath : String
  src/main/java/spark/resource/ClassPathResource.java:61  path : String
  src/main/java/spark/resource/ClassPathResource.java:62  path : String
  src/main/java/spark/resource/ClassPathResource.java:75  path : String
  src/main/java/spark/resource/ClassPathResource.java:77  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ClassPathResource.java:77  cleanPath(...) : String
  src/main/java/spark/resource/ClassPathResource.java:81  pathToUse : String
  src/main/java/spark/resource/ClassPathResource.java:81  this [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:75  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:62  this <constr(this)> [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:61  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:70  new ClassPathResource(...) : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:72  resource : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:117  parameter this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:120  this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:120  this.path
```

Sanitizer-like methods: `canonical` (code: M04); their code is in the appendix.

Sink:

```java
   114       * @return if exists.
   115       */
   116      @Override
   117      public boolean exists() {
   118          URL url;
   119          if (this.clazz != null) {
>  120              url = this.clazz.getResource(this.path);
   121          } else {
   122              url = this.classLoader.getResource(this.path);
   123          }
   124          return (url != null);
   125      }
   126  
```

## A08  perwendel__spark_CVE-2016-9177_2.5.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/ClassPathResource.java:122`
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:60  path : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:66  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ClassPathResourceHandler.java:66  canonical(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:68  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:68  addPaths(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:70  addedPath : String
  src/main/java/spark/resource/ClassPathResource.java:61  path : String
  src/main/java/spark/resource/ClassPathResource.java:62  path : String
  src/main/java/spark/resource/ClassPathResource.java:75  path : String
  src/main/java/spark/resource/ClassPathResource.java:77  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ClassPathResource.java:77  cleanPath(...) : String
  src/main/java/spark/resource/ClassPathResource.java:81  pathToUse : String
  src/main/java/spark/resource/ClassPathResource.java:81  this [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:75  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:62  this <constr(this)> [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:61  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:70  new ClassPathResource(...) : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:72  resource : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:117  parameter this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:122  this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:122  this.path
```

Sanitizer-like methods: `canonical` (code: M04); their code is in the appendix.

Sink:

```java
   116      @Override
   117      public boolean exists() {
   118          URL url;
   119          if (this.clazz != null) {
   120              url = this.clazz.getResource(this.path);
   121          } else {
>  122              url = this.classLoader.getResource(this.path);
   123          }
   124          return (url != null);
   125      }
   126  
   127      /**
   128       * This implementation opens an InputStream for the given class path resource.
```

## A09  perwendel__spark_CVE-2016-9177_2.5.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/ClassPathResource.java:139`
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:60  path : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:66  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ClassPathResourceHandler.java:66  canonical(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:68  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:68  addPaths(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:70  addedPath : String
  src/main/java/spark/resource/ClassPathResource.java:61  path : String
  src/main/java/spark/resource/ClassPathResource.java:62  path : String
  src/main/java/spark/resource/ClassPathResource.java:75  path : String
  src/main/java/spark/resource/ClassPathResource.java:77  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ClassPathResource.java:77  cleanPath(...) : String
  src/main/java/spark/resource/ClassPathResource.java:81  pathToUse : String
  src/main/java/spark/resource/ClassPathResource.java:81  this [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:75  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:62  this <constr(this)> [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:61  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:70  new ClassPathResource(...) : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:81  ...?...:... : ClassPathResource [path] : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  getResource(...) : ClassPathResource [path] : String
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:86  getResource(...) : ClassPathResource [path] : String
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:92  resource : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:136  parameter this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:139  this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:139  this.path
```

Sanitizer-like methods: `canonical` (code: M04); their code is in the appendix.

Sink:

```java
   133       * @return the input stream.
   134       */
   135      @Override
   136      public InputStream getInputStream() throws IOException {
   137          InputStream is;
   138          if (this.clazz != null) {
>  139              is = this.clazz.getResourceAsStream(this.path);
   140          } else {
   141              is = this.classLoader.getResourceAsStream(this.path);
   142          }
   143          if (is == null) {
   144              throw new FileNotFoundException(getDescription() + " cannot be opened because it does not exist");
   145          }
```

## A10  perwendel__spark_CVE-2016-9177_2.5.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/ClassPathResource.java:141`
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:60  path : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:66  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ClassPathResourceHandler.java:66  canonical(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:68  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:68  addPaths(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:70  addedPath : String
  src/main/java/spark/resource/ClassPathResource.java:61  path : String
  src/main/java/spark/resource/ClassPathResource.java:62  path : String
  src/main/java/spark/resource/ClassPathResource.java:75  path : String
  src/main/java/spark/resource/ClassPathResource.java:77  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ClassPathResource.java:77  cleanPath(...) : String
  src/main/java/spark/resource/ClassPathResource.java:81  pathToUse : String
  src/main/java/spark/resource/ClassPathResource.java:81  this [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:75  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:62  this <constr(this)> [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:61  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:70  new ClassPathResource(...) : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:81  ...?...:... : ClassPathResource [path] : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  getResource(...) : ClassPathResource [path] : String
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:86  getResource(...) : ClassPathResource [path] : String
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:92  resource : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:136  parameter this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:141  this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:141  this.path
```

Sanitizer-like methods: `canonical` (code: M04); their code is in the appendix.

Sink:

```java
   135      @Override
   136      public InputStream getInputStream() throws IOException {
   137          InputStream is;
   138          if (this.clazz != null) {
   139              is = this.clazz.getResourceAsStream(this.path);
   140          } else {
>  141              is = this.classLoader.getResourceAsStream(this.path);
   142          }
   143          if (is == null) {
   144              throw new FileNotFoundException(getDescription() + " cannot be opened because it does not exist");
   145          }
   146          return is;
   147      }
```

## A11  perwendel__spark_CVE-2016-9177_2.5.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/ClassPathResource.java:161`
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:60  path : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:66  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ClassPathResourceHandler.java:66  canonical(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:68  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:68  addPaths(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:70  addedPath : String
  src/main/java/spark/resource/ClassPathResource.java:61  path : String
  src/main/java/spark/resource/ClassPathResource.java:62  path : String
  src/main/java/spark/resource/ClassPathResource.java:75  path : String
  src/main/java/spark/resource/ClassPathResource.java:77  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ClassPathResource.java:77  cleanPath(...) : String
  src/main/java/spark/resource/ClassPathResource.java:81  pathToUse : String
  src/main/java/spark/resource/ClassPathResource.java:81  this [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:75  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:62  this <constr(this)> [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:61  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:70  new ClassPathResource(...) : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:81  ...?...:... : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:60  path : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:66  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ClassPathResourceHandler.java:66  canonical(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:68  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:68  addPaths(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:70  addedPath : String
  src/main/java/spark/resource/ClassPathResource.java:61  path : String
  src/main/java/spark/resource/ClassPathResource.java:62  path : String
  src/main/java/spark/resource/ClassPathResource.java:75  path : String
  src/main/java/spark/resource/ClassPathResource.java:77  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ClassPathResource.java:77  cleanPath(...) : String
  src/main/java/spark/resource/ClassPathResource.java:81  pathToUse : String
  src/main/java/spark/resource/ClassPathResource.java:81  this [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:75  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:62  this <constr(this)> [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:61  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:70  new ClassPathResource(...) : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:72  resource : ClassPathResource [path] : String
  src/main/java/spark/resource/AbstractFileResolvingResource.java:44  parameter this : ClassPathResource [path] : String
  src/main/java/spark/resource/AbstractFileResolvingResource.java:45  this <.method> : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:158  parameter this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:161  this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:161  this.path
```

Sanitizer-like methods: `canonical` (code: M04); their code is in the appendix.

Sink:

```java
   155       * @return the url.
   156       */
   157      @Override
   158      public URL getURL() throws IOException {
   159          URL url;
   160          if (this.clazz != null) {
>  161              url = this.clazz.getResource(this.path);
   162          } else {
   163              url = this.classLoader.getResource(this.path);
   164          }
   165          if (url == null) {
   166              throw new FileNotFoundException(getDescription() + " cannot be resolved to URL because it does not exist");
   167          }
```

## A12  perwendel__spark_CVE-2016-9177_2.5.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/ClassPathResource.java:163`
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:60  path : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:66  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ClassPathResourceHandler.java:66  canonical(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:68  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:68  addPaths(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:70  addedPath : String
  src/main/java/spark/resource/ClassPathResource.java:61  path : String
  src/main/java/spark/resource/ClassPathResource.java:62  path : String
  src/main/java/spark/resource/ClassPathResource.java:75  path : String
  src/main/java/spark/resource/ClassPathResource.java:77  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ClassPathResource.java:77  cleanPath(...) : String
  src/main/java/spark/resource/ClassPathResource.java:81  pathToUse : String
  src/main/java/spark/resource/ClassPathResource.java:81  this [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:75  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:62  this <constr(this)> [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:61  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:70  new ClassPathResource(...) : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:81  ...?...:... : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:60  path : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:66  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ClassPathResourceHandler.java:66  canonical(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:68  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:68  addPaths(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:70  addedPath : String
  src/main/java/spark/resource/ClassPathResource.java:61  path : String
  src/main/java/spark/resource/ClassPathResource.java:62  path : String
  src/main/java/spark/resource/ClassPathResource.java:75  path : String
  src/main/java/spark/resource/ClassPathResource.java:77  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ClassPathResource.java:77  cleanPath(...) : String
  src/main/java/spark/resource/ClassPathResource.java:81  pathToUse : String
  src/main/java/spark/resource/ClassPathResource.java:81  this [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:75  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:62  this <constr(this)> [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:61  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:70  new ClassPathResource(...) : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:72  resource : ClassPathResource [path] : String
  src/main/java/spark/resource/AbstractFileResolvingResource.java:44  parameter this : ClassPathResource [path] : String
  src/main/java/spark/resource/AbstractFileResolvingResource.java:45  this <.method> : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:158  parameter this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:163  this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:163  this.path
```

Sanitizer-like methods: `canonical` (code: M04); their code is in the appendix.

Sink:

```java
   157      @Override
   158      public URL getURL() throws IOException {
   159          URL url;
   160          if (this.clazz != null) {
   161              url = this.clazz.getResource(this.path);
   162          } else {
>  163              url = this.classLoader.getResource(this.path);
   164          }
   165          if (url == null) {
   166              throw new FileNotFoundException(getDescription() + " cannot be resolved to URL because it does not exist");
   167          }
   168          return url;
   169      }
```

## A13  perwendel__spark_CVE-2018-9159_2.7.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/AbstractFileResolvingResource.java:112`
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical, cleanPath

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ExternalResourceHandler.java:60  path : String
  src/main/java/spark/resource/ExternalResourceHandler.java:66  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ExternalResourceHandler.java:66  canonical(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:68  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ExternalResourceHandler.java:68  addPaths(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:70  addedPath : String
  src/main/java/spark/resource/ExternalResource.java:39  path : String
  src/main/java/spark/resource/ExternalResource.java:40  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
* src/main/java/spark/resource/ExternalResource.java:40  cleanPath(...) : String
  src/main/java/spark/resource/ExternalResource.java:40  new File(...) : File
  src/main/java/spark/resource/ExternalResource.java:40  this <.field> [post update] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:39  parameter this [Return] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:70  new ExternalResource(...) : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:83  resource : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractResourceHandler.java:59  getResource(...) : ExternalResource [file] : File
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:91  getResource(...) : ExternalResource [file] : File
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:93  resource : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:106  parameter this : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:111  this <.method> : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:44  parameter this : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:45  this <.method> : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:77  parameter this : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:78  this <.field> : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:78  file : File
  src/main/java/spark/resource/ExternalResource.java:78  toURI(...) : URI
  src/main/java/spark/resource/ExternalResource.java:78  toURL(...) : URL
  src/main/java/spark/resource/AbstractFileResolvingResource.java:45  getURL(...) : URL
  src/main/java/spark/resource/AbstractFileResolvingResource.java:46  url : URL
  src/main/java/spark/utils/ResourceUtils.java:210  resourceUrl : URL
  src/main/java/spark/utils/ResourceUtils.java:222  resourceUrl : URL
  src/main/java/spark/utils/ResourceUtils.java:222  getFile(...) : String
  src/main/java/spark/utils/ResourceUtils.java:222  new File(...) : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:46  getFile(...) : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:111  getFile(...) : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:112  file
```

Sanitizer-like methods: `canonical` (code: M06), `cleanPath` (code: M07); their code is in the appendix.

Sink:

```java
   106      public boolean isReadable() {
   107          try {
   108              URL url = getURL();
   109              if (ResourceUtils.isFileURL(url)) {
   110                  // Proceed with file system resolution...
   111                  File file = getFile();
>  112                  return (file.canRead() && !file.isDirectory());
   113              } else {
   114                  return true;
   115              }
   116          } catch (IOException ex) {
   117              return false;
   118          }
```

## A14  perwendel__spark_CVE-2018-9159_2.7.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/AbstractFileResolvingResource.java:112`
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical, cleanPath

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ExternalResourceHandler.java:60  path : String
  src/main/java/spark/resource/ExternalResourceHandler.java:66  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ExternalResourceHandler.java:66  canonical(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:68  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ExternalResourceHandler.java:68  addPaths(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:70  addedPath : String
  src/main/java/spark/resource/ExternalResource.java:39  path : String
  src/main/java/spark/resource/ExternalResource.java:40  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
* src/main/java/spark/resource/ExternalResource.java:40  cleanPath(...) : String
  src/main/java/spark/resource/ExternalResource.java:40  new File(...) : File
  src/main/java/spark/resource/ExternalResource.java:40  this <.field> [post update] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:39  parameter this [Return] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:70  new ExternalResource(...) : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:83  resource : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractResourceHandler.java:59  getResource(...) : ExternalResource [file] : File
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:91  getResource(...) : ExternalResource [file] : File
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:93  resource : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:106  parameter this : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:111  this <.method> : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:44  parameter this : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:45  this <.method> : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:77  parameter this : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:78  this <.field> : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:78  file : File
  src/main/java/spark/resource/ExternalResource.java:78  toURI(...) : URI
  src/main/java/spark/resource/ExternalResource.java:78  toURL(...) : URL
  src/main/java/spark/resource/AbstractFileResolvingResource.java:45  getURL(...) : URL
  src/main/java/spark/resource/AbstractFileResolvingResource.java:46  url : URL
  src/main/java/spark/utils/ResourceUtils.java:210  resourceUrl : URL
  src/main/java/spark/utils/ResourceUtils.java:222  resourceUrl : URL
  src/main/java/spark/utils/ResourceUtils.java:222  getFile(...) : String
  src/main/java/spark/utils/ResourceUtils.java:222  new File(...) : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:46  getFile(...) : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:111  getFile(...) : File
  src/main/java/spark/resource/AbstractFileResolvingResource.java:112  file
```

Sanitizer-like methods: `canonical` (code: M06), `cleanPath` (code: M07); their code is in the appendix.

Sink:

```java
   106      public boolean isReadable() {
   107          try {
   108              URL url = getURL();
   109              if (ResourceUtils.isFileURL(url)) {
   110                  // Proceed with file system resolution...
   111                  File file = getFile();
>  112                  return (file.canRead() && !file.isDirectory());
   113              } else {
   114                  return true;
   115              }
   116          } catch (IOException ex) {
   117              return false;
   118          }
```

## A15  perwendel__spark_CVE-2018-9159_2.7.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/ExternalResource.java:52`
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ExternalResourceHandler.java:60  path : String
  src/main/java/spark/resource/ExternalResourceHandler.java:66  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ExternalResourceHandler.java:66  canonical(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:68  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ExternalResourceHandler.java:68  addPaths(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:70  addedPath : String
  src/main/java/spark/resource/ExternalResource.java:39  path : String
  src/main/java/spark/resource/ExternalResource.java:40  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ExternalResource.java:40  cleanPath(...) : String
  src/main/java/spark/resource/ExternalResource.java:40  new File(...) : File
  src/main/java/spark/resource/ExternalResource.java:40  this <.field> [post update] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:39  parameter this [Return] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:70  new ExternalResource(...) : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:72  resource : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:51  parameter this : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:52  this <.field> : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:52  file
```

Sanitizer-like methods: `canonical` (code: M06); their code is in the appendix.

Sink:

```java
    46       *
    47       * @return true if and only if the file denoted by this
    48       * abstract pathname exists and is a directory;
    49       * false otherwise
    50       */
    51      public boolean isDirectory() {
>   52          return file.isDirectory();
    53      }
    54  
    55      @Override
    56      public boolean exists() {
    57          return file.exists();
    58      }
```

## A16  perwendel__spark_CVE-2018-9159_2.7.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/ExternalResource.java:57`
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ExternalResourceHandler.java:60  path : String
  src/main/java/spark/resource/ExternalResourceHandler.java:66  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ExternalResourceHandler.java:66  canonical(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:68  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ExternalResourceHandler.java:68  addPaths(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:70  addedPath : String
  src/main/java/spark/resource/ExternalResource.java:39  path : String
  src/main/java/spark/resource/ExternalResource.java:40  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ExternalResource.java:40  cleanPath(...) : String
  src/main/java/spark/resource/ExternalResource.java:40  new File(...) : File
  src/main/java/spark/resource/ExternalResource.java:40  this <.field> [post update] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:39  parameter this [Return] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:70  new ExternalResource(...) : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:72  resource : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:56  parameter this : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:57  this <.field> : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:57  file
```

Sanitizer-like methods: `canonical` (code: M06); their code is in the appendix.

Sink:

```java
    51      public boolean isDirectory() {
    52          return file.isDirectory();
    53      }
    54  
    55      @Override
    56      public boolean exists() {
>   57          return file.exists();
    58      }
    59  
    60      @Override
    61      public String getDescription() {
    62          return "external resource [" + file.getAbsolutePath() + "]";
    63      }
```

## A17  perwendel__spark_CVE-2018-9159_2.7.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/ExternalResource.java:67`
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ExternalResourceHandler.java:60  path : String
  src/main/java/spark/resource/ExternalResourceHandler.java:66  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ExternalResourceHandler.java:66  canonical(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:68  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ExternalResourceHandler.java:68  addPaths(...) : String
  src/main/java/spark/resource/ExternalResourceHandler.java:70  addedPath : String
  src/main/java/spark/resource/ExternalResource.java:39  path : String
  src/main/java/spark/resource/ExternalResource.java:40  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ExternalResource.java:40  cleanPath(...) : String
  src/main/java/spark/resource/ExternalResource.java:40  new File(...) : File
  src/main/java/spark/resource/ExternalResource.java:40  this <.field> [post update] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:39  parameter this [Return] : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:70  new ExternalResource(...) : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResourceHandler.java:83  resource : ExternalResource [file] : File
  src/main/java/spark/resource/AbstractResourceHandler.java:59  getResource(...) : ExternalResource [file] : File
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:91  getResource(...) : ExternalResource [file] : File
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:100  resource : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:66  parameter this : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:67  this <.field> : ExternalResource [file] : File
  src/main/java/spark/resource/ExternalResource.java:67  file
```

Sanitizer-like methods: `canonical` (code: M06); their code is in the appendix.

Sink:

```java
    61      public String getDescription() {
    62          return "external resource [" + file.getAbsolutePath() + "]";
    63      }
    64  
    65      @Override
    66      public InputStream getInputStream() throws IOException {
>   67          return new FileInputStream(file);
    68      }
    69  
    70      /**
    71       * This implementation returns a URL for the underlying class path resource.
    72       *
    73       * @see java.lang.ClassLoader#getResource(String)
```

## A18  perwendel__spark_CVE-2018-9159_2.7.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/ClassPathResource.java:120`  **(inside the method fixed for the CVE)**
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:61  path : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:67  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ClassPathResourceHandler.java:67  canonical(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:69  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:69  addPaths(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:71  addedPath : String
  src/main/java/spark/resource/ClassPathResource.java:61  path : String
  src/main/java/spark/resource/ClassPathResource.java:62  path : String
  src/main/java/spark/resource/ClassPathResource.java:75  path : String
  src/main/java/spark/resource/ClassPathResource.java:77  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ClassPathResource.java:77  cleanPath(...) : String
  src/main/java/spark/resource/ClassPathResource.java:81  pathToUse : String
  src/main/java/spark/resource/ClassPathResource.java:81  this [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:75  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:62  this <constr(this)> [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:61  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:71  new ClassPathResource(...) : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:73  resource : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:117  parameter this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:120  this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:120  this.path
```

Sanitizer-like methods: `canonical` (code: M06); their code is in the appendix.

Sink:

```java
   114       * @return if exists.
   115       */
   116      @Override
   117      public boolean exists() {
   118          URL url;
   119          if (this.clazz != null) {
>  120              url = this.clazz.getResource(this.path);
   121          } else {
   122              url = this.classLoader.getResource(this.path);
   123          }
   124          return (url != null);
   125      }
   126  
```

## A19  perwendel__spark_CVE-2018-9159_2.7.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/ClassPathResource.java:122`  **(inside the method fixed for the CVE)**
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:61  path : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:67  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ClassPathResourceHandler.java:67  canonical(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:69  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:69  addPaths(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:71  addedPath : String
  src/main/java/spark/resource/ClassPathResource.java:61  path : String
  src/main/java/spark/resource/ClassPathResource.java:62  path : String
  src/main/java/spark/resource/ClassPathResource.java:75  path : String
  src/main/java/spark/resource/ClassPathResource.java:77  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ClassPathResource.java:77  cleanPath(...) : String
  src/main/java/spark/resource/ClassPathResource.java:81  pathToUse : String
  src/main/java/spark/resource/ClassPathResource.java:81  this [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:75  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:62  this <constr(this)> [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:61  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:71  new ClassPathResource(...) : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:73  resource : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:117  parameter this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:122  this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:122  this.path
```

Sanitizer-like methods: `canonical` (code: M06); their code is in the appendix.

Sink:

```java
   116      @Override
   117      public boolean exists() {
   118          URL url;
   119          if (this.clazz != null) {
   120              url = this.clazz.getResource(this.path);
   121          } else {
>  122              url = this.classLoader.getResource(this.path);
   123          }
   124          return (url != null);
   125      }
   126  
   127      /**
   128       * This implementation opens an InputStream for the given class path resource.
```

## A20  perwendel__spark_CVE-2018-9159_2.7.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/ClassPathResource.java:139`  **(inside the method fixed for the CVE)**
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:61  path : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:67  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ClassPathResourceHandler.java:67  canonical(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:69  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:69  addPaths(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:71  addedPath : String
  src/main/java/spark/resource/ClassPathResource.java:61  path : String
  src/main/java/spark/resource/ClassPathResource.java:62  path : String
  src/main/java/spark/resource/ClassPathResource.java:75  path : String
  src/main/java/spark/resource/ClassPathResource.java:77  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ClassPathResource.java:77  cleanPath(...) : String
  src/main/java/spark/resource/ClassPathResource.java:81  pathToUse : String
  src/main/java/spark/resource/ClassPathResource.java:81  this [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:75  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:62  this <constr(this)> [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:61  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:71  new ClassPathResource(...) : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:84  resource : ClassPathResource [path] : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  getResource(...) : ClassPathResource [path] : String
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:91  getResource(...) : ClassPathResource [path] : String
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:100  resource : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:136  parameter this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:139  this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:139  this.path
```

Sanitizer-like methods: `canonical` (code: M06); their code is in the appendix.

Sink:

```java
   133       * @return the input stream.
   134       */
   135      @Override
   136      public InputStream getInputStream() throws IOException {
   137          InputStream is;
   138          if (this.clazz != null) {
>  139              is = this.clazz.getResourceAsStream(this.path);
   140          } else {
   141              is = this.classLoader.getResourceAsStream(this.path);
   142          }
   143          if (is == null) {
   144              throw new FileNotFoundException(getDescription() + " cannot be opened because it does not exist");
   145          }
```

## A21  perwendel__spark_CVE-2018-9159_2.7.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/ClassPathResource.java:141`  **(inside the method fixed for the CVE)**
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:61  path : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:67  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ClassPathResourceHandler.java:67  canonical(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:69  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:69  addPaths(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:71  addedPath : String
  src/main/java/spark/resource/ClassPathResource.java:61  path : String
  src/main/java/spark/resource/ClassPathResource.java:62  path : String
  src/main/java/spark/resource/ClassPathResource.java:75  path : String
  src/main/java/spark/resource/ClassPathResource.java:77  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ClassPathResource.java:77  cleanPath(...) : String
  src/main/java/spark/resource/ClassPathResource.java:81  pathToUse : String
  src/main/java/spark/resource/ClassPathResource.java:81  this [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:75  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:62  this <constr(this)> [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:61  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:71  new ClassPathResource(...) : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:84  resource : ClassPathResource [path] : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  getResource(...) : ClassPathResource [path] : String
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:91  getResource(...) : ClassPathResource [path] : String
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:100  resource : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:136  parameter this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:141  this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:141  this.path
```

Sanitizer-like methods: `canonical` (code: M06); their code is in the appendix.

Sink:

```java
   135      @Override
   136      public InputStream getInputStream() throws IOException {
   137          InputStream is;
   138          if (this.clazz != null) {
   139              is = this.clazz.getResourceAsStream(this.path);
   140          } else {
>  141              is = this.classLoader.getResourceAsStream(this.path);
   142          }
   143          if (is == null) {
   144              throw new FileNotFoundException(getDescription() + " cannot be opened because it does not exist");
   145          }
   146          return is;
   147      }
```

## A22  perwendel__spark_CVE-2018-9159_2.7.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/ClassPathResource.java:161`  **(inside the method fixed for the CVE)**
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:61  path : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:67  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ClassPathResourceHandler.java:67  canonical(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:69  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:69  addPaths(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:71  addedPath : String
  src/main/java/spark/resource/ClassPathResource.java:61  path : String
  src/main/java/spark/resource/ClassPathResource.java:62  path : String
  src/main/java/spark/resource/ClassPathResource.java:75  path : String
  src/main/java/spark/resource/ClassPathResource.java:77  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ClassPathResource.java:77  cleanPath(...) : String
  src/main/java/spark/resource/ClassPathResource.java:81  pathToUse : String
  src/main/java/spark/resource/ClassPathResource.java:81  this [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:75  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:62  this <constr(this)> [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:61  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:71  new ClassPathResource(...) : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:84  resource : ClassPathResource [path] : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  getResource(...) : ClassPathResource [path] : String
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:91  getResource(...) : ClassPathResource [path] : String
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:93  resource : ClassPathResource [path] : String
  src/main/java/spark/resource/AbstractFileResolvingResource.java:106  parameter this : ClassPathResource [path] : String
  src/main/java/spark/resource/AbstractFileResolvingResource.java:108  this <.method> : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:158  parameter this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:161  this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:161  this.path
```

Sanitizer-like methods: `canonical` (code: M06); their code is in the appendix.

Sink:

```java
   155       * @return the url.
   156       */
   157      @Override
   158      public URL getURL() throws IOException {
   159          URL url;
   160          if (this.clazz != null) {
>  161              url = this.clazz.getResource(this.path);
   162          } else {
   163              url = this.classLoader.getResource(this.path);
   164          }
   165          if (url == null) {
   166              throw new FileNotFoundException(getDescription() + " cannot be resolved to URL because it does not exist");
   167          }
```

## A23  perwendel__spark_CVE-2018-9159_2.7.1

- Rule: `java/path-injection`  Sink: `src/main/java/spark/resource/ClassPathResource.java:163`  **(inside the method fixed for the CVE)**
- CodeQL message: This path depends on a [user-provided value](1).
This path depends on a [user-provided value](2).
This path depends on a [user-provided value](3).
This path depends on a [user-provided value](4).
This path depends on a [user-provided value](5).
- Sanitizer-like steps: canonical

Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):

```
  src/main/java/spark/resource/AbstractResourceHandler.java:50  getServletPath(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  servletPath : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:83  segment1 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:58  addPaths(...) : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  pathInContext : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:61  path : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:67  path : String
  src/main/java/spark/resource/UriPath.java:32  path : String
  src/main/java/spark/resource/UriPath.java:34  path : String
* src/main/java/spark/resource/ClassPathResourceHandler.java:67  canonical(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:69  path : String
  src/main/java/spark/resource/AbstractResourceHandler.java:80  segment2 : String
  src/main/java/spark/resource/AbstractResourceHandler.java:85  segment2 : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:69  addPaths(...) : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:71  addedPath : String
  src/main/java/spark/resource/ClassPathResource.java:61  path : String
  src/main/java/spark/resource/ClassPathResource.java:62  path : String
  src/main/java/spark/resource/ClassPathResource.java:75  path : String
  src/main/java/spark/resource/ClassPathResource.java:77  path : String
  src/main/java/spark/utils/StringUtils.java:218  path : String
  src/main/java/spark/utils/StringUtils.java:222  path : String
  src/main/java/spark/utils/StringUtils.java:131  inString : String
  src/main/java/spark/utils/StringUtils.java:133  inString : String
  src/main/java/spark/utils/StringUtils.java:222  replace(...) : String
  src/main/java/spark/utils/StringUtils.java:231  pathToUse : String
  src/main/java/spark/utils/StringUtils.java:231  substring(...) : String
  src/main/java/spark/utils/StringUtils.java:266  ... + ... : String
  src/main/java/spark/resource/ClassPathResource.java:77  cleanPath(...) : String
  src/main/java/spark/resource/ClassPathResource.java:81  pathToUse : String
  src/main/java/spark/resource/ClassPathResource.java:81  this [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:75  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:62  this <constr(this)> [post update] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:61  parameter this [Return] : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:71  new ClassPathResource(...) : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResourceHandler.java:84  resource : ClassPathResource [path] : String
  src/main/java/spark/resource/AbstractResourceHandler.java:59  getResource(...) : ClassPathResource [path] : String
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:91  getResource(...) : ClassPathResource [path] : String
  src/main/java/spark/staticfiles/StaticFilesConfiguration.java:93  resource : ClassPathResource [path] : String
  src/main/java/spark/resource/AbstractFileResolvingResource.java:106  parameter this : ClassPathResource [path] : String
  src/main/java/spark/resource/AbstractFileResolvingResource.java:108  this <.method> : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:158  parameter this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:163  this : ClassPathResource [path] : String
  src/main/java/spark/resource/ClassPathResource.java:163  this.path
```

Sanitizer-like methods: `canonical` (code: M06); their code is in the appendix.

Sink:

```java
   157      @Override
   158      public URL getURL() throws IOException {
   159          URL url;
   160          if (this.clazz != null) {
   161              url = this.clazz.getResource(this.path);
   162          } else {
>  163              url = this.classLoader.getResource(this.path);
   164          }
   165          if (url == null) {
   166              throw new FileNotFoundException(getDescription() + " cannot be resolved to URL because it does not exist");
   167          }
   168          return url;
   169      }
```

# Appendix: code of the sanitizer-like methods

## M01  `canonicalize` in ESAPI__esapi-java-legacy_CVE-2022-23457_2.2.3.1 (src/main/java/org/owasp/esapi/reference/DefaultEncoder.java)

```java
   124  	public String canonicalize( String input ) {
   125  		if ( input == null ) {
   126  			return null;
   127  		}
   128  
   129          // Issue 231 - These are reverse boolean logic in the Encoder interface, so we need to invert these values - CS
   130  		return canonicalize(input, 
   131  							!ESAPI.securityConfiguration().getAllowMultipleEncoding(),
   132  							!ESAPI.securityConfiguration().getAllowMixedEncoding() );
   133  	}
```

## M02  `getValid` in ESAPI__esapi-java-legacy_CVE-2022-23457_2.2.3.1 (src/main/java/org/owasp/esapi/reference/validation/StringValidationRule.java)

```java
   262  	public String getValid( String context, String input ) throws ValidationException
   263  	{
   264  		String data = null;
   265  
   266  		// check for empty/null
   267  		if(checkEmpty(context, input) == null)
   268  			return null;
   269  
   270  		// check length
   271  		checkLength(context, input);
   272  
   273  		// canonicalize
   274  		if (canonicalizeInput) {
   275  		    data = encoder.canonicalize(input);
   276  		} else {
   277  		    String message = String.format("Input validation excludes canonicalization.  Context: %s   Input: %s", context, input);
   278  		    LOGGER.warning(Logger.SECURITY_AUDIT, message);
   279              data = input;
   280  		}
   281  
   282  		// check whitelist patterns
   283  		checkWhitelist(context, data, input);
   284  
   285  		// check blacklist patterns
   286  		checkBlacklist(context, data, input);
   287  			
   288  		// validation passed
   289  		return data;
   290  	}
```

## M03  `getValidInput` in ESAPI__esapi-java-legacy_CVE-2022-23457_2.2.3.1 (src/main/java/org/owasp/esapi/reference/DefaultValidator.java)

```java
   191  	public String getValidInput(String context, String input, String type, int maxLength, boolean allowNull) throws ValidationException {
   192  		return getValidInput(context, input, type, maxLength, allowNull, true);
   193  	}
```

## M04  `canonical` in perwendel__spark_CVE-2016-9177_2.5.1 (src/main/java/spark/resource/UriPath.java)

```java
    32      public static String canonical(String path) {
    33          if (path == null || path.length() == 0) {
    34              return path;
    35          }
    36  
    37          int end = path.length();
    38          int start = path.lastIndexOf('/', end);
    39  
    40          search:
    41          while (end > 0) {
    42              switch (end - start) {
    43                  case 2: // possible single dot
    44                      if (path.charAt(start + 1) != '.') {
    45                          break;
    46                      }
    47                      break search;
    48                  case 3: // possible double dot
    49                      if (path.charAt(start + 1) != '.' || path.charAt(start + 2) != '.') {
    50                          break;
    51                      }
    52                      break search;
    53              }
    54  
    55              end = start;
    56              start = path.lastIndexOf('/', end - 1);
    57          }
    58  
    59          // If we have checked the entire string
    60          if (start >= end) {
    61              return path;
    62          }
    63  
    64          StringBuilder buf = new StringBuilder(path);
    65          int delStart = -1;
    66          int delEnd = -1;
    67          int skip = 0;
    68  
    69          while (end > 0) {
    70              switch (end - start) {
    71                  case 2: // possible single dot
    72                      if (buf.charAt(start + 1) != '.') {
    73                          if (skip > 0 && --skip == 0) {
    74                              delStart = start >= 0 ? start : 0;
    75                              if (delStart > 0 && delEnd == buf.length() && buf.charAt(delEnd - 1) == '.') {
    76                                  delStart++;
    77                              }
    78                          }
    79                          break;
    80                      }
    81  
    82                      if (start < 0 && buf.length() > 2 && buf.charAt(1) == '/' && buf.charAt(2) == '/') {
    83                          break;
    84                      }
    85  
    86                      if (delEnd < 0) {
    87                          delEnd = end;
    88                      }
    89                      delStart = start;
    90                      if (delStart < 0 || delStart == 0 && buf.charAt(delStart) == '/') {
    91                          delStart++;
    92                          if (delEnd < buf.length() && buf.charAt(delEnd) == '/') {
    93                              delEnd++;
    94                          }
    95                          break;
    96                      }
    97                      if (end == buf.length()) {
    98                          delStart++;
    99                      }
   100  
   101                      end = start--;
   102                      while (start >= 0 && buf.charAt(start) != '/') {
   103                          start--;
   104                      }
   105                      continue;
   106  
   107                  case 3: // possible double dot
   108                      if (buf.charAt(start + 1) != '.' || buf.charAt(start + 2) != '.') {
   109                          if (skip > 0 && --skip == 0) {
   110                              delStart = start >= 0 ? start : 0;
   111                              if (delStart > 0 && delEnd == buf.length() && buf.charAt(delEnd - 1) == '.') {
   112                                  delStart++;
   113                              }
   114                          }
   115                          break;
   116                      }
   117  
   118                      delStart = start;
   119                      if (delEnd < 0) {
   120                          delEnd = end;
   121                      }
   122  
   123                      skip++;
   124                      end = start--;
   125                      while (start >= 0 && buf.charAt(start) != '/') {
   126                          start--;
   127                      }
   128                      continue;
   129  
   130                  default:
   131                      if (skip > 0 && --skip == 0) {
   132                          delStart = start >= 0 ? start : 0;
   133                          if (delEnd == buf.length() && buf.charAt(delEnd - 1) == '.') {
   134                              delStart++;
   135                          }
   136                      }
   137              }
   138  
   139              // Do the delete
   140              if (skip <= 0 && delStart >= 0 && delEnd >= delStart) {
   141                  buf.delete(delStart, delEnd);
   142                  delStart = delEnd = -1;
   143                  if (skip > 0) {
   144                      delEnd = end;
   145                  }
   146              }
   147  
   148              end = start--;
   149              while (start >= 0 && buf.charAt(start) != '/') {
   150                  start--;
   151              }
   152          }
   153  
   154          // Too many ..
   155          if (skip > 0) {
   156              return null;
   157          }
   158  
   159          // Do the delete
   160          if (delEnd >= 0) {
   161              buf.delete(delStart, delEnd);
   162          }
   163  
   164          return buf.toString();
   165      }
```

## M05  `cleanPath` in perwendel__spark_CVE-2016-9177_2.5.1 (src/main/java/spark/utils/StringUtils.java)

```java
   218      public static String cleanPath(String path) {
   219          if (path == null) {
   220              return null;
   221          }
   222          String pathToUse = replace(path, WINDOWS_FOLDER_SEPARATOR, FOLDER_SEPARATOR);
   223  
   224          // Strip prefix from path to analyze, to not treat it as part of the
   225          // first path element. This is necessary to correctly parse paths like
   226          // "file:core/../core/io/Resource.class", where the ".." should just
   227          // strip the first "core" directory while keeping the "file:" prefix.
   228          int prefixIndex = pathToUse.indexOf(":");
   229          String prefix = "";
   230          if (prefixIndex != -1) {
   231              prefix = pathToUse.substring(0, prefixIndex + 1);
   232              pathToUse = pathToUse.substring(prefixIndex + 1);
   233          }
   234          if (pathToUse.startsWith(FOLDER_SEPARATOR)) {
   235              prefix = prefix + FOLDER_SEPARATOR;
   236              pathToUse = pathToUse.substring(1);
   237          }
   238  
   239          String[] pathArray = delimitedListToStringArray(pathToUse, FOLDER_SEPARATOR);
   240          List<String> pathElements = new LinkedList<>();
   241          int tops = 0;
   242  
   243          for (int i = pathArray.length - 1; i >= 0; i--) {
   244              String element = pathArray[i];
   245              if (CURRENT_PATH.equals(element)) {
   246                  // Points to current directory - drop it.
   247              } else if (TOP_PATH.equals(element)) {
   248                  // Registering top path found.
   249                  tops++;
   250              } else {
   251                  if (tops > 0) {
   252                      // Merging path element with element corresponding to top path.
   253                      tops--;
   254                  } else {
   255                      // Normal path element found.
   256                      pathElements.add(0, element);
   257                  }
   258              }
   259          }
   260  
   261          // Remaining top paths need to be retained.
   262          for (int i = 0; i < tops; i++) {
   263              pathElements.add(0, TOP_PATH);
   264          }
   265  
   266          return prefix + collectionToDelimitedString(pathElements, FOLDER_SEPARATOR);
   267      }
```

## M06  `canonical` in perwendel__spark_CVE-2018-9159_2.7.1 (src/main/java/spark/resource/UriPath.java)

```java
    32      public static String canonical(String path) {
    33          if (path == null || path.length() == 0) {
    34              return path;
    35          }
    36  
    37          int end = path.length();
    38          int start = path.lastIndexOf('/', end);
    39  
    40          search:
    41          while (end > 0) {
    42              switch (end - start) {
    43                  case 2: // possible single dot
    44                      if (path.charAt(start + 1) != '.') {
    45                          break;
    46                      }
    47                      break search;
    48                  case 3: // possible double dot
    49                      if (path.charAt(start + 1) != '.' || path.charAt(start + 2) != '.') {
    50                          break;
    51                      }
    52                      break search;
    53              }
    54  
    55              end = start;
    56              start = path.lastIndexOf('/', end - 1);
    57          }
    58  
    59          // If we have checked the entire string
    60          if (start >= end) {
    61              return path;
    62          }
    63  
    64          StringBuilder buf = new StringBuilder(path);
    65          int delStart = -1;
    66          int delEnd = -1;
    67          int skip = 0;
    68  
    69          while (end > 0) {
    70              switch (end - start) {
    71                  case 2: // possible single dot
    72                      if (buf.charAt(start + 1) != '.') {
    73                          if (skip > 0 && --skip == 0) {
    74                              delStart = start >= 0 ? start : 0;
    75                              if (delStart > 0 && delEnd == buf.length() && buf.charAt(delEnd - 1) == '.') {
    76                                  delStart++;
    77                              }
    78                          }
    79                          break;
    80                      }
    81  
    82                      if (start < 0 && buf.length() > 2 && buf.charAt(1) == '/' && buf.charAt(2) == '/') {
    83                          break;
    84                      }
    85  
    86                      if (delEnd < 0) {
    87                          delEnd = end;
    88                      }
    89                      delStart = start;
    90                      if (delStart < 0 || delStart == 0 && buf.charAt(delStart) == '/') {
    91                          delStart++;
    92                          if (delEnd < buf.length() && buf.charAt(delEnd) == '/') {
    93                              delEnd++;
    94                          }
    95                          break;
    96                      }
    97                      if (end == buf.length()) {
    98                          delStart++;
    99                      }
   100  
   101                      end = start--;
   102                      while (start >= 0 && buf.charAt(start) != '/') {
   103                          start--;
   104                      }
   105                      continue;
   106  
   107                  case 3: // possible double dot
   108                      if (buf.charAt(start + 1) != '.' || buf.charAt(start + 2) != '.') {
   109                          if (skip > 0 && --skip == 0) {
   110                              delStart = start >= 0 ? start : 0;
   111                              if (delStart > 0 && delEnd == buf.length() && buf.charAt(delEnd - 1) == '.') {
   112                                  delStart++;
   113                              }
   114                          }
   115                          break;
   116                      }
   117  
   118                      delStart = start;
   119                      if (delEnd < 0) {
   120                          delEnd = end;
   121                      }
   122  
   123                      skip++;
   124                      end = start--;
   125                      while (start >= 0 && buf.charAt(start) != '/') {
   126                          start--;
   127                      }
   128                      continue;
   129  
   130                  default:
   131                      if (skip > 0 && --skip == 0) {
   132                          delStart = start >= 0 ? start : 0;
   133                          if (delEnd == buf.length() && buf.charAt(delEnd - 1) == '.') {
   134                              delStart++;
   135                          }
   136                      }
   137              }
   138  
   139              // Do the delete
   140              if (skip <= 0 && delStart >= 0 && delEnd >= delStart) {
   141                  buf.delete(delStart, delEnd);
   142                  delStart = delEnd = -1;
   143              }
   144  
   145              end = start--;
   146              while (start >= 0 && buf.charAt(start) != '/') {
   147                  start--;
   148              }
   149          }
   150  
   151          // Too many ..
   152          if (skip > 0) {
   153              return null;
   154          }
   155  
   156          // Do the delete
   157          if (delEnd >= 0) {
   158              buf.delete(delStart, delEnd);
   159          }
   160  
   161          return buf.toString();
   162      }
```

## M07  `cleanPath` in perwendel__spark_CVE-2018-9159_2.7.1 (src/main/java/spark/utils/StringUtils.java)

```java
   218      public static String cleanPath(String path) {
   219          if (path == null) {
   220              return null;
   221          }
   222          String pathToUse = replace(path, WINDOWS_FOLDER_SEPARATOR, FOLDER_SEPARATOR);
   223  
   224          // Strip prefix from path to analyze, to not treat it as part of the
   225          // first path element. This is necessary to correctly parse paths like
   226          // "file:core/../core/io/Resource.class", where the ".." should just
   227          // strip the first "core" directory while keeping the "file:" prefix.
   228          int prefixIndex = pathToUse.indexOf(":");
   229          String prefix = "";
   230          if (prefixIndex != -1) {
   231              prefix = pathToUse.substring(0, prefixIndex + 1);
   232              pathToUse = pathToUse.substring(prefixIndex + 1);
   233          }
   234          if (pathToUse.startsWith(FOLDER_SEPARATOR)) {
   235              prefix = prefix + FOLDER_SEPARATOR;
   236              pathToUse = pathToUse.substring(1);
   237          }
   238  
   239          String[] pathArray = delimitedListToStringArray(pathToUse, FOLDER_SEPARATOR);
   240          List<String> pathElements = new LinkedList<>();
   241          int tops = 0;
   242  
   243          for (int i = pathArray.length - 1; i >= 0; i--) {
   244              String element = pathArray[i];
   245              if (CURRENT_PATH.equals(element)) {
   246                  // Points to current directory - drop it.
   247              } else if (TOP_PATH.equals(element)) {
   248                  // Registering top path found.
   249                  tops++;
   250              } else {
   251                  if (tops > 0) {
   252                      // Merging path element with element corresponding to top path.
   253                      tops--;
   254                  } else {
   255                      // Normal path element found.
   256                      pathElements.add(0, element);
   257                  }
   258              }
   259          }
   260  
   261          // Remaining top paths need to be retained.
   262          for (int i = 0; i < tops; i++) {
   263              pathElements.add(0, TOP_PATH);
   264          }
   265  
   266          return prefix + collectionToDelimitedString(pathElements, FOLDER_SEPARATOR);
   267      }
```

