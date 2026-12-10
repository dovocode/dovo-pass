#import "DovoPasskeys.h"
#include "../../../../packages/passkeys/include/dovo_pass.h"
NSString *DovoPasskeysExecute(NSString *input) {
  NSData *bytes = [input dataUsingEncoding:NSUTF8StringEncoding];
  DovoBuffer result = dovo_pass_execute(bytes.bytes, bytes.length);
  NSString *output = [[NSString alloc] initWithBytes:result.data length:result.len encoding:NSUTF8StringEncoding];
  dovo_pass_free(result);
  return output ?: @"{\"error\":\"The native credential operation failed.\"}";
}
