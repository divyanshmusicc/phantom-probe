#import <Foundation/Foundation.h>

@interface ProbeRunner : NSObject
+ (NSDictionary *)runAll;
+ (NSString *)textReport:(NSDictionary *)report;
@end
