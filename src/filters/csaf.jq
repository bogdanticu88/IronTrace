def text: tostring | gsub("[\u0000-\u001f]";" ");
def walk_products($vendor;$model;$release):
  . as $branch
  | (if .category=="vendor" then .name else $vendor end) as $v
  | (if .category=="product_name" then .name else $model end) as $m
  | (if .category=="product_version" then .name else $release end) as $r
  | (if .product then {key:.product.product_id,value:[$v,($m // .product.name),$r,.product.name]} else empty end),
    (.branches[]? | walk_products($v;$m;$r));
.document as $doc
| ([.product_tree.branches[]? | walk_products(null;null;null)] | from_entries) as $products
| .vulnerabilities[] as $issue
| ($issue.cve // $issue.title // $doc.tracking.id) as $subject
| ($issue.product_status // {} | to_entries[]) as $status
| $status.value[] as $pid
| ($products[$pid] // error("unresolved CSAF product: " + $pid)) as $p
| (if $p[2]==null then "review"
   elif $status.key=="known_affected" then "affected"
   elif $status.key=="known_not_affected" then "unaffected"
   else "review" end) as $claim
| [([$doc.tracking.id,$subject,$pid,$status.key]|@json),$subject,$doc.title,
   ($p[0] // $doc.publisher.name),$p[1],($p[2] // ""),$doc.tracking.id,
   $doc.publisher.name,$doc.tracking.current_release_date[0:10],$claim,
   ($p[3]+" / "+$status.key)] | map(if .==null then error("missing CSAF field") else text end) | @csv
